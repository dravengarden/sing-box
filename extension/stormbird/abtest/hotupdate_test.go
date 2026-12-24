package abtest

import (
	"context"
	"errors"
	"io"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/extension/stormbird/tcpinfo"
	"github.com/sagernet/sing-box/extension/stormbird/telemetry"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"
)

func TestABTestHotUpdateWeightsCommitRollbackAndRace(t *testing.T) {
	outs := map[string]adapter.Outbound{
		"ctrl":  &stubOut{tag: "ctrl"},
		"treat": &stubOut{tag: "treat"},
		"cand":  &stubOut{tag: "cand"},
	}
	mgr := &stubMgr{m: outs}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)

	initial := Options{
		ExperimentID: "exp-ramp",
		ControlArm:   "control",
		BaselineArm:  "treatment",
		BucketBy:     "destination",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "ctrl", Weight: 0},
			{Name: "treatment", Outbound: "treat", Weight: 95},
			{Name: "candidate", Outbound: "cand", Weight: 5},
		},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "proxy", initial)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	if !slices.Equal(g.Dependencies(), []string{"ctrl", "treat", "cand"}) {
		t.Fatalf("initial Dependencies() = %v", g.Dependencies())
	}

	resolve := func(tag string) (adapter.Outbound, bool) {
		o, ok := outs[tag]
		return o, ok
	}

	// Telemetry dir change must be rejected fail-closed.
	badOpts := initial
	badOpts.Telemetry.Dir = "other-dir"
	if _, err := g.PrepareUpdate(badOpts, resolve); !errors.Is(err, ErrHotUpdateIneligible) {
		t.Fatalf("expected ErrHotUpdateIneligible for telemetry dir change, got %v", err)
	}

	badOpts = initial
	badOpts.Telemetry.OTLP = &telemetry.OTLPOptions{Endpoint: "unix:///run/collector.sock"}
	if _, err := g.PrepareUpdate(badOpts, resolve); !errors.Is(err, ErrHotUpdateIneligible) {
		t.Fatalf("expected ErrHotUpdateIneligible for telemetry otlp change, got %v", err)
	}

	// Concurrent dials while hot-updating weights 95/5 -> 50/50 -> rollback -> 0/100.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					md := adapter.InboundContext{Domain: "example.com"}
					out, rel, err := g.SelectForRoute(N.NetworkTCP, md)
					if err == nil && out != nil {
						c, derr := out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
						if derr == nil {
							_ = c.Close()
						}
					}
					if rel != nil {
						rel()
					}
					_ = g.Snapshot()
					_ = g.Dependencies()
				}
			}
		}()
	}

	step50 := initial
	step50.Arms = []ArmOptions{
		{Name: "control", Outbound: "ctrl", Weight: 0},
		{Name: "treatment", Outbound: "treat", Weight: 50},
		{Name: "candidate", Outbound: "cand", Weight: 50},
	}
	tx, err := g.PrepareUpdate(step50, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate step50: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit step50: %v", err)
	}
	snap := g.Snapshot()
	if snap.Arms[1].Weight != 50 || snap.Arms[2].Weight != 50 {
		t.Fatalf("unexpected weights after commit: %+v", snap.Arms)
	}

	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback step50: %v", err)
	}
	snap = g.Snapshot()
	if snap.Arms[1].Weight != 95 || snap.Arms[2].Weight != 5 {
		t.Fatalf("unexpected weights after rollback: %+v", snap.Arms)
	}

	step100 := initial
	step100.ExperimentID = "exp-promoted"
	step100.Arms = []ArmOptions{
		{Name: "control", Outbound: "ctrl", Weight: 0},
		{Name: "candidate", Outbound: "cand", Weight: 100},
	}
	step100.BaselineArm = "control"
	tx2, err := g.PrepareUpdate(step100, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate step100: %v", err)
	}
	if err := tx2.Commit(); err != nil {
		t.Fatalf("Commit step100: %v", err)
	}
	close(stop)
	wg.Wait()

	snap = g.Snapshot()
	if snap.ExperimentID != "exp-promoted" || snap.Arms[1].Weight != 100 {
		t.Fatalf("unexpected final snapshot: %+v", snap)
	}
	if !slices.Equal(g.Dependencies(), []string{"ctrl", "cand"}) {
		t.Fatalf("Dependencies() after arm removal = %v, want [ctrl cand]", g.Dependencies())
	}
}

func TestABTestHotUpdateGuardrailResetsLatencyDrainAndInflightIsolation(t *testing.T) {
	outs := map[string]adapter.Outbound{
		"ctrl-out": &stubOut{tag: "ctrl-out"},
		"tr-out":   &stubOut{tag: "tr-out"},
	}
	mgr := &stubMgr{m: outs}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)

	guardOn := true
	initial := Options{
		ExperimentID: "exp-win",
		ControlArm:   "control",
		BaselineArm:  "control",
		BucketBy:     "destination",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "ctrl-out", Weight: 50},
			{Name: "treatment", Outbound: "tr-out", Weight: 50},
		},
		Guardrail: GuardrailOptions{Enabled: &guardOn, MinFlows: 10, MaxErrorRate: 0.15},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "proxy-ab", initial)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	// Start an in-flight connection BEFORE the hot update on the treatment arm.
	g.mu.Lock()
	g.arms[0].weight = 0
	g.arms[1].weight = 100
	g.mu.Unlock()
	preOut, preRel, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "inflight.example"})
	if err != nil {
		t.Fatalf("SelectForRoute pre-commit: %v", err)
	}
	defer preRel()
	preConn, err := preOut.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	if err != nil {
		t.Fatalf("DialContext pre-commit: %v", err)
	}

	// Seed window, latency samples, and active drain on treatment arm.
	now := time.Now()
	g.mu.Lock()
	g.arms[0].weight = 50
	g.arms[1].weight = 50
	g.arms[0].acct.flowsOK, g.arms[0].winOK = 50, 20
	g.arms[1].acct.flowsOK, g.arms[1].acct.flowsErr, g.arms[1].winOK, g.arms[1].winErr = 5, 5, 5, 5
	g.arms[1].ewmaTTFB = 999.0
	g.arms[1].hasTTFB = true
	g.arms[1].destTTFB = map[string]destLatencySample{"a.example": {ewmaMs: 999.0, at: now}}
	g.arms[1].drainedUntil = now.Add(10 * time.Minute)
	g.arms[1].drainReason = "ttfb_regression_vs_control"
	g.mu.Unlock()

	resolve := func(tag string) (adapter.Outbound, bool) {
		o, ok := outs[tag]
		return o, ok
	}

	// Guardrail-only change (weights unchanged!) must clear winOK/winErr, ewmaTTFB, destTTFB, drainedUntil, drainReason.
	nextOpts := initial
	nextOpts.Guardrail.MaxErrorRate = 0.25
	abTx, err := g.PrepareUpdate(nextOpts, resolve)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	var _ group.MembershipParticipant = abTx

	mtx, err := group.PrepareMembershipWithParticipants(nil, []group.MembershipParticipant{abTx})
	if err != nil {
		t.Fatalf("PrepareMembershipWithParticipants: %v", err)
	}
	if err := mtx.Commit(context.Background()); err != nil {
		t.Fatalf("commit: %v", err)
	}

	// Close the pre-commit in-flight connection AFTER commit: must NOT corrupt saved rollback arm or new window.
	_ = preConn.Close()

	snap := g.Snapshot()
	for _, arm := range snap.Arms {
		if arm.Name == "treatment" {
			// Lifetime flowsOK credited (+1 from closed preConn -> 6), while window/TTFB/drain stay clean!
			if arm.FlowsOK != 6 || arm.FlowsErr != 5 {
				t.Fatalf("expected lifetime flows 6/5, got %d/%d", arm.FlowsOK, arm.FlowsErr)
			}
			if arm.WinOK != 0 || arm.WinErr != 0 {
				t.Fatalf("expected rolling window clean 0/0 after guardrail change, got %d/%d", arm.WinOK, arm.WinErr)
			}
			if arm.EWMATTFBMs != 0 || arm.Drained || arm.DrainReason != "" {
				t.Fatalf("expected stale latency & drain cleared on guardrail change, got %+v", arm)
			}
		}
	}

	if err := mtx.Rollback(context.Background()); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	snap = g.Snapshot()
	for _, arm := range snap.Arms {
		if arm.Name == "treatment" {
			// Saved rollback arm must be untouched by the post-commit close of preConn!
			if arm.WinOK != 5 || arm.WinErr != 5 || arm.EWMATTFBMs != 999.0 || !arm.Drained || arm.DrainReason != "ttfb_regression_vs_control" {
				t.Fatalf("expected pristine rollback arm restored, got %+v", arm)
			}
		}
	}
}

func TestABTestWeightOverflowCycleAndStaleRollbackRejected(t *testing.T) {
	leafA := &stubOut{tag: "leaf-a"}
	leafB := &stubOut{tag: "leaf-b"}
	outs := map[string]adapter.Outbound{"leaf-a": leafA, "leaf-b": leafB}
	mgr := &stubMgr{m: outs}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	logger := log.NewNOPFactory().Logger()

	// Weight sum overflow (including 2^32 wrap) rejected in New.
	overflowNew := Options{
		ExperimentID: "exp-ovf",
		Arms: []ArmOptions{
			{Name: "a", Outbound: "leaf-a", Weight: math.MaxInt32},
			{Name: "b", Outbound: "leaf-b", Weight: 1},
		},
	}
	if _, err := New(ctx, nil, logger, "ab-ovf", overflowNew); err == nil {
		t.Fatal("expected New to reject total weight > MaxInt32")
	}

	opts1 := Options{
		ExperimentID: "exp-1",
		Arms: []ArmOptions{
			{Name: "a", Outbound: "leaf-a", Weight: 50},
			{Name: "b", Outbound: "leaf-b", Weight: 50},
		},
	}
	raw1, err := New(ctx, nil, logger, "ab-1", opts1)
	if err != nil {
		t.Fatalf("New ab-1: %v", err)
	}
	ab1 := raw1.(*Group)
	if err := ab1.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger)); err != nil {
		t.Fatalf("Start ab-1: %v", err)
	}
	defer ab1.Close()

	raw2, err := New(ctx, nil, logger, "ab-2", opts1)
	if err != nil {
		t.Fatalf("New ab-2: %v", err)
	}
	ab2 := raw2.(*Group)
	if err := ab2.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger)); err != nil {
		t.Fatalf("Start ab-2: %v", err)
	}
	defer ab2.Close()

	outs["ab-1"] = ab1
	outs["ab-2"] = ab2
	resolve := func(tag string) (adapter.Outbound, bool) { o, ok := outs[tag]; return o, ok }

	// Weight overflow rejected in PrepareUpdate.
	if _, err := ab1.PrepareUpdate(overflowNew, resolve); err == nil {
		t.Fatal("expected PrepareUpdate to reject weight overflow")
	}

	// Mutual 2-group cycle rejected by PrepareMembershipWithParticipants AND concurrent standalone commits.
	toAB2 := opts1
	toAB2.Arms = []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "ab-2", Weight: 50}}
	toAB1 := opts1
	toAB1.Arms = []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "ab-1", Weight: 50}}

	p1, err := ab1.PrepareUpdate(toAB2, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate ab-1 -> ab-2: %v", err)
	}
	p2, err := ab2.PrepareUpdate(toAB1, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate ab-2 -> ab-1: %v", err)
	}
	if _, err := group.PrepareMembershipWithParticipants(nil, []group.MembershipParticipant{p1, p2}); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for mutual ab_test cycle, got %v", err)
	}

	// Committing p1 standalone makes ab-1 -> ab-2 live; committing stale p2 (ab-2 -> ab-1) must now be rejected.
	if err := p1.Commit(); err != nil {
		t.Fatalf("p1.Commit: %v", err)
	}
	if err := p2.Commit(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected concurrent cross-transaction cycle rejected with ErrMembershipInvalid, got %v", err)
	}
	// Fresh PrepareUpdate on ab-2 succeeds so atomic rewrites work (Finding #13),
	// while standalone Commit rejects the live cycle ab-2 -> ab-1 -> ab-2.
	p2Fresh, err := ab2.PrepareUpdate(toAB1, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate for atomic rewrite candidate should succeed: %v", err)
	}
	if err := p2Fresh.Commit(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected standalone Commit to reject indirect cycle, got %v", err)
	}
	// Atomic mixed rewrite swapping live ab-1 -> ab-2 to ab-1 -> leaves AND ab-2 -> ab-1 MUST succeed!
	p1Drop, err := ab1.PrepareUpdate(opts1, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate ab-1 drop edge: %v", err)
	}
	swapTx, err := group.PrepareMembershipWithParticipants(nil, []group.MembershipParticipant{p1Drop, p2Fresh})
	if err != nil {
		t.Fatalf("PrepareMembershipWithParticipants atomic swap: %v", err)
	}
	if err := swapTx.Commit(context.Background()); err != nil {
		t.Fatalf("atomic swap Commit: %v", err)
	}
	if err := swapTx.Rollback(context.Background()); err != nil {
		t.Fatalf("atomic swap Rollback: %v", err)
	}

	// Stale rollback check: commit a second update on ab-1, then p1.Rollback must fail with ErrMembershipConflict.
	p1Next, err := ab1.PrepareUpdate(opts1, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate ab-1 reset: %v", err)
	}
	if err := p1Next.Commit(); err != nil {
		t.Fatalf("p1Next.Commit: %v", err)
	}
	if err := p1.Rollback(); !errors.Is(err, group.ErrMembershipConflict) {
		t.Fatalf("expected ErrMembershipConflict on stale ab_test rollback, got %v", err)
	}
}

type leasedStubOut struct {
	stubOut
	activeLeases atomic.Int32
	totalLeases  atomic.Int32
}

func (l *leasedStubOut) AcquireDialer() (N.Dialer, func(), error) {
	l.activeLeases.Add(1)
	l.totalLeases.Add(1)
	var once sync.Once
	return l, func() {
		once.Do(func() {
			l.activeLeases.Add(-1)
		})
	}, nil
}

func TestABTestNestedSelectorLeaseAndMixedTransactionRace(t *testing.T) {
	leafA := &leasedStubOut{stubOut: stubOut{tag: "leaf-a"}}
	leafB := &leasedStubOut{stubOut: stubOut{tag: "leaf-b"}}
	leafC := &leasedStubOut{stubOut: stubOut{tag: "leaf-c"}}
	mgr := &stubMgr{m: map[string]adapter.Outbound{
		"leaf-a": leafA,
		"leaf-b": leafB,
		"leaf-c": leafC,
	}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	logger := log.NewNOPFactory().Logger()

	selRaw, err := group.NewSelector(ctx, nil, logger, "sel-nested", option.SelectorOutboundOptions{
		Outbounds: []string{"leaf-a", "leaf-b"},
	})
	if err != nil {
		t.Fatalf("NewSelector: %v", err)
	}
	sel := selRaw.(*group.Selector)
	if err := sel.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger)); err != nil {
		t.Fatalf("Selector.Start: %v", err)
	}
	mgr.m["sel-nested"] = sel

	abOpts := Options{
		ExperimentID: "exp-nested",
		ControlArm:   "control",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "leaf-c", Weight: 0},
			{Name: "nested", Outbound: "sel-nested", Weight: 100},
		},
	}
	abRaw, err := New(ctx, nil, logger, "ab-top", abOpts)
	if err != nil {
		t.Fatalf("New ab-top: %v", err)
	}
	ab := abRaw.(*Group)
	if err := ab.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger)); err != nil {
		t.Fatalf("Start ab-top: %v", err)
	}
	defer ab.Close()

	// Single selection through nested native Selector must acquire and release dialer lease via SelectedWithDialerLease.
	out, rel, err := ab.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "nested.example"})
	if err != nil {
		t.Fatalf("SelectForRoute nested: %v", err)
	}
	if leafA.activeLeases.Load() != 1 {
		t.Fatalf("expected 1 active lease on leaf-a, got %d", leafA.activeLeases.Load())
	}
	c, err := out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	if err != nil {
		t.Fatalf("DialContext nested: %v", err)
	}
	_ = c.Close()
	rel()
	if leafA.activeLeases.Load() != 0 || leafA.totalLeases.Load() != 1 {
		t.Fatalf("expected lease released (active=0 total=1), got active=%d total=%d", leafA.activeLeases.Load(), leafA.totalLeases.Load())
	}

	// Concurrent dials during atomic mixed native Selector + ab_test MembershipTransaction commit & rollback.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					o, r, derr := ab.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "race.example"})
					if derr == nil && o != nil {
						conn, cerr := o.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
						if cerr == nil {
							_ = conn.Close()
						}
					}
					if r != nil {
						r()
					}
				}
			}
		}()
	}

	nextAB := abOpts
	nextAB.Arms = []ArmOptions{
		{Name: "control", Outbound: "leaf-c", Weight: 50},
		{Name: "nested", Outbound: "sel-nested", Weight: 50},
	}
	abTx, err := ab.PrepareUpdate(nextAB, mgr.Outbound)
	if err != nil {
		t.Fatalf("ab.PrepareUpdate: %v", err)
	}
	mtx, err := group.PrepareMembershipWithParticipants(
		[]group.MembershipUpdate{{Group: sel, Members: []adapter.Outbound{leafB, leafC}, Fallback: "leaf-b"}},
		[]group.MembershipParticipant{abTx},
	)
	if err != nil {
		t.Fatalf("PrepareMembershipWithParticipants: %v", err)
	}
	if err := mtx.Commit(context.Background()); err != nil {
		t.Fatalf("mixed Commit: %v", err)
	}
	if err := mtx.Rollback(context.Background()); err != nil {
		t.Fatalf("mixed Rollback: %v", err)
	}
	close(stop)
	wg.Wait()

	if leafA.activeLeases.Load() != 0 || leafB.activeLeases.Load() != 0 || leafC.activeLeases.Load() != 0 {
		t.Fatalf("leaked leases after mixed race: a=%d b=%d c=%d",
			leafA.activeLeases.Load(), leafB.activeLeases.Load(), leafC.activeLeases.Load())
	}
}

type genBumpNestedSelector struct {
	stubOut
	onSelect func() (adapter.Outbound, func(), error)
}

var _ adapter.RoutedOutboundSelector = (*genBumpNestedSelector)(nil)

func (g *genBumpNestedSelector) All() []string                     { return []string{"leaf-gen1"} }
func (g *genBumpNestedSelector) Selected(string) adapter.Outbound  { return nil }
func (g *genBumpNestedSelector) AttachConnection(io.Closer) func() { return func() {} }
func (g *genBumpNestedSelector) SelectForRoute(string, adapter.InboundContext) (adapter.Outbound, func(), error) {
	return g.onSelect()
}

func TestABTestNestedSelectRetriesOnConcurrentGenerationChange(t *testing.T) {
	leafGen1 := &leasedStubOut{stubOut: stubOut{tag: "leaf-gen1"}}
	leafGen2 := &leasedStubOut{stubOut: stubOut{tag: "leaf-gen2"}}
	var nested *genBumpNestedSelector
	outs := map[string]adapter.Outbound{
		"leaf-gen1": leafGen1,
		"leaf-gen2": leafGen2,
	}
	mgr := &stubMgr{m: outs}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	logger := log.NewNOPFactory().Logger()

	var ab *Group
	var calls atomic.Int32
	nested = &genBumpNestedSelector{
		stubOut: stubOut{tag: "nested-gen"},
		onSelect: func() (adapter.Outbound, func(), error) {
			if calls.Add(1) == 1 {
				// Simulate an atomic hot update committing between ab_test's pick and nested return.
				nextOpts := Options{
					ExperimentID: "exp-gen2",
					ControlArm:   "control",
					Arms: []ArmOptions{
						{Name: "control", Outbound: "leaf-gen2", Weight: 100},
						{Name: "nested", Outbound: "nested-gen", Weight: 0},
					},
				}
				tx, err := ab.PrepareUpdate(nextOpts, mgr.Outbound)
				if err != nil {
					return nil, nil, err
				}
				if err := tx.Commit(); err != nil {
					return nil, nil, err
				}
			}
			_, rel, err := leafGen1.AcquireDialer()
			return leafGen1, rel, err
		},
	}
	outs["nested-gen"] = nested

	raw, err := New(ctx, nil, logger, "ab-retry", Options{
		ExperimentID: "exp-gen1",
		ControlArm:   "control",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "leaf-gen2", Weight: 0},
			{Name: "nested", Outbound: "nested-gen", Weight: 100},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ab = raw.(*Group)
	if err := ab.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger)); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer ab.Close()

	out, rel, err := ab.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "retry.example"})
	if err != nil {
		t.Fatalf("SelectForRoute retry: %v", err)
	}
	defer rel()

	// Attempt 1's leaf-gen1 lease must have been released on retry, and attempt 2 selected gen2's leaf-gen2!
	if out.Tag() != "leaf-gen2" {
		t.Fatalf("expected retry to select gen2 leaf-gen2, got %s", out.Tag())
	}
	if leafGen1.activeLeases.Load() != 0 {
		t.Fatalf("leaked attempt-1 lease on leaf-gen1: active=%d", leafGen1.activeLeases.Load())
	}
	if leafGen2.activeLeases.Load() != 1 {
		t.Fatalf("expected active lease on leaf-gen2: active=%d", leafGen2.activeLeases.Load())
	}
	rel()
	if leafGen2.activeLeases.Load() != 0 {
		t.Fatalf("expected leaf-gen2 lease released: active=%d", leafGen2.activeLeases.Load())
	}
}

func TestABTestConcurrentMutualCycleCommitPostPrepareCycleAndCyclicRollback(t *testing.T) {
	leafA := &stubOut{tag: "leaf-a"}
	leafB := &stubOut{tag: "leaf-b"}
	logger := log.NewNOPFactory().Logger()

	// 1. Finding #1: True concurrent A->B and B->A commits must NEVER both succeed.
	for iter := 0; iter < 40; iter++ {
		outs := map[string]adapter.Outbound{"leaf-a": leafA, "leaf-b": leafB}
		mgr := &stubMgr{m: outs}
		ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
		baseOpts := Options{
			ExperimentID: "exp-conc",
			ControlArm:   "a",
			Arms:         []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "leaf-b", Weight: 50}},
		}
		rawA, _ := New(ctx, nil, logger, "ab-a", baseOpts)
		rawB, _ := New(ctx, nil, logger, "ab-b", baseOpts)
		abA, abB := rawA.(*Group), rawB.(*Group)
		_ = abA.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger))
		_ = abB.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger))
		outs["ab-a"] = abA
		outs["ab-b"] = abB
		resolve := func(tag string) (adapter.Outbound, bool) { o, ok := outs[tag]; return o, ok }

		optsAB := baseOpts
		optsAB.Arms = []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "ab-b", Weight: 50}}
		optsBA := baseOpts
		optsBA.Arms = []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "ab-a", Weight: 50}}

		txA, err := abA.PrepareUpdate(optsAB, resolve)
		if err != nil {
			t.Fatalf("PrepareUpdate A: %v", err)
		}
		txB, err := abB.PrepareUpdate(optsBA, resolve)
		if err != nil {
			t.Fatalf("PrepareUpdate B: %v", err)
		}

		start := make(chan struct{})
		var errA, errB error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; errA = txA.Commit() }()
		go func() { defer wg.Done(); <-start; errB = txB.Commit() }()
		close(start)
		wg.Wait()

		if errA == nil && errB == nil {
			t.Fatalf("iter %d: BOTH concurrent A->B and B->A commits succeeded (mutual cycle published!)", iter)
		}
		if errA != nil && errB != nil {
			t.Fatalf("iter %d: expected one commit to succeed, got errA=%v errB=%v", iter, errA, errB)
		}
		_ = abA.Close()
		_ = abB.Close()
	}

	// 2. Finding #3: Prepare A->B while B->leaves; commit B->C where C->A; A.Commit() MUST fail!
	outs := map[string]adapter.Outbound{"leaf-a": leafA, "leaf-b": leafB}
	mgr := &stubMgr{m: outs}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	baseOpts := Options{
		ExperimentID: "exp-postprep",
		ControlArm:   "a",
		Arms:         []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "leaf-b", Weight: 50}},
	}
	rawA, _ := New(ctx, nil, logger, "grp-a", baseOpts)
	rawB, _ := New(ctx, nil, logger, "grp-b", baseOpts)
	rawC, _ := New(ctx, nil, logger, "grp-c", baseOpts)
	abA, abB, abC := rawA.(*Group), rawB.(*Group), rawC.(*Group)
	_ = abA.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger))
	_ = abB.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger))
	_ = abC.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger))
	defer abA.Close()
	defer abB.Close()
	defer abC.Close()
	outs["grp-a"] = abA
	outs["grp-b"] = abB
	outs["grp-c"] = abC
	resolve := func(tag string) (adapter.Outbound, bool) { o, ok := outs[tag]; return o, ok }

	// Set C -> A first.
	cToA := baseOpts
	cToA.Arms = []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "grp-a", Weight: 50}}
	txC, err := abC.PrepareUpdate(cToA, resolve)
	if err != nil {
		t.Fatalf("prepare C->A: %v", err)
	}
	if err := txC.Commit(); err != nil {
		t.Fatalf("commit C->A: %v", err)
	}

	// Prepare A -> B while B still points only to leaves (C is not reachable from A yet).
	aToB := baseOpts
	aToB.Arms = []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "grp-b", Weight: 50}}
	txA, err := abA.PrepareUpdate(aToB, resolve)
	if err != nil {
		t.Fatalf("prepare A->B: %v", err)
	}

	// Now commit B -> C (still acyclic: B->C->A->leaves).
	bToC := baseOpts
	bToC.Arms = []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "grp-c", Weight: 50}}
	txB, err := abB.PrepareUpdate(bToC, resolve)
	if err != nil {
		t.Fatalf("prepare B->C: %v", err)
	}
	if err := txB.Commit(); err != nil {
		t.Fatalf("commit B->C: %v", err)
	}

	// Committing stale txA (A->B) now closes A->B->C->A and MUST be rejected!
	if err := txA.Commit(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for post-prepare transitive cycle, got %v", err)
	}

	// 3. Finding #4: Rollback restoring an edge that closes a cycle must fail.
	// Remove C -> A (txCDrop), commit A -> C (txAC), then txCDrop.Rollback() must fail!
	txCDrop, err := abC.PrepareUpdate(baseOpts, resolve)
	if err != nil {
		t.Fatalf("prepare C drop A: %v", err)
	}
	if err := txCDrop.Commit(); err != nil {
		t.Fatalf("commit C drop A: %v", err)
	}
	aToC := baseOpts
	aToC.Arms = []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "grp-c", Weight: 50}}
	txAC, err := abA.PrepareUpdate(aToC, resolve)
	if err != nil {
		t.Fatalf("prepare A->C: %v", err)
	}
	if err := txAC.Commit(); err != nil {
		t.Fatalf("commit A->C: %v", err)
	}
	if err := txCDrop.Rollback(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid when rollback closes C->A->C cycle, got %v", err)
	}
}

func TestABTestEnrolledParticipantRejectsStandaloneRollback(t *testing.T) {
	outs := map[string]adapter.Outbound{
		"leaf-a": &stubOut{tag: "leaf-a"},
		"leaf-b": &stubOut{tag: "leaf-b"},
	}
	mgr := &stubMgr{m: outs}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	logger := log.NewNOPFactory().Logger()

	initial := Options{
		ExperimentID: "exp-enroll",
		ControlArm:   "a",
		Arms:         []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 90}, {Name: "b", Outbound: "leaf-b", Weight: 10}},
	}
	raw, _ := New(ctx, nil, logger, "ab-enroll", initial)
	ab := raw.(*Group)
	_ = ab.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger))
	defer ab.Close()

	next := initial
	next.Arms = []ArmOptions{{Name: "a", Outbound: "leaf-a", Weight: 50}, {Name: "b", Outbound: "leaf-b", Weight: 50}}
	abTx, err := ab.PrepareUpdate(next, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate: %v", err)
	}
	mtx, err := group.PrepareMembershipWithParticipants(nil, []group.MembershipParticipant{abTx})
	if err != nil {
		t.Fatalf("PrepareMembershipWithParticipants: %v", err)
	}
	// Standalone Commit on enrolled transaction must be rejected.
	if err := abTx.Commit(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for standalone Commit on enrolled tx, got %v", err)
	}
	if err := mtx.Commit(context.Background()); err != nil {
		t.Fatalf("mtx.Commit: %v", err)
	}
	// Standalone Rollback on enrolled transaction must be rejected and NOT split the mixed commit.
	if err := abTx.Rollback(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for standalone Rollback on enrolled tx, got %v", err)
	}
	if snap := ab.Snapshot(); snap.Arms[0].Weight != 50 {
		t.Fatalf("standalone Rollback mutated enrolled group: %+v", snap.Arms)
	}
	if err := mtx.Rollback(context.Background()); err != nil {
		t.Fatalf("mtx.Rollback: %v", err)
	}
	if snap := ab.Snapshot(); snap.Arms[0].Weight != 90 {
		t.Fatalf("mixed Rollback did not restore weight 90: %+v", snap.Arms)
	}
}

func TestABTestBaselineControlChangeClearsDrainRollbackPreservesLifetimeAndNotifies(t *testing.T) {
	outs := map[string]adapter.Outbound{
		"ctrl":  &stubOut{tag: "ctrl"},
		"base2": &stubOut{tag: "base2"},
		"treat": &stubOut{tag: "treat"},
	}
	mgr := &stubMgr{m: outs}
	history := urltest.NewHistoryStorage()
	sub := observable.NewSubscriber[struct{}](16)
	history.AddUpdateHook(sub)
	defer func() {
		_ = sub.Close()
		_ = history.Close()
	}()
	var notifyHits atomic.Int32
	ch, done := sub.Subscription()
	go func() {
		for {
			select {
			case <-ch:
				notifyHits.Add(1)
			case <-done:
				return
			}
		}
	}()

	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	ctx = service.ContextWithPtr(ctx, history)
	logger := log.NewNOPFactory().Logger()

	guardOn := true
	initial := Options{
		ExperimentID: "exp-life",
		ControlArm:   "control",
		BaselineArm:  "control",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "ctrl", Weight: 50},
			{Name: "base2", Outbound: "base2", Weight: 0},
			{Name: "treatment", Outbound: "treat", Weight: 50},
		},
		Guardrail: GuardrailOptions{Enabled: &guardOn, MinFlows: 10, MaxErrorRate: 0.15},
	}
	raw, _ := New(ctx, nil, logger, "ab-life", initial)
	ab := raw.(*Group)
	_ = ab.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger))
	defer ab.Close()

	// Seed lifetime counters and drain on treatment, plus open a pre-commit connection.
	ab.mu.Lock()
	ab.arms[2].acct.flowsOK = 10
	ab.arms[2].acct.bytesRx = 1000
	ab.arms[2].drainedUntil = time.Now().Add(10 * time.Minute)
	ab.arms[2].drainReason = "ttfb_regression_vs_control"
	preArm := ab.arms[0]
	preGen := ab.membershipRevision
	ab.mu.Unlock()

	// 1. Finding #11: Change ONLY baseline_arm (same weights) -> clears stale drain on treatment!
	next := initial
	next.BaselineArm = "base2"
	tx, err := ab.PrepareUpdate(next, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate baseline change: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit baseline change: %v", err)
	}
	snap := ab.Snapshot()
	if snap.Arms[2].Drained || snap.Arms[2].DrainReason != "" {
		t.Fatalf("baseline_arm change preserved stale drain: %+v", snap.Arms[2])
	}

	// 2. Finding #12: Pre-commit flow closes during active update + new flow recorded during update.
	ab.recordOutcome(preArm, preGen, "exp-life", N.NetworkTCP, "pre.example", 5*time.Millisecond, 10*time.Millisecond, 20*time.Millisecond, 400, 100, tcpinfo.Snapshot{}, nil)
	ab.mu.RLock()
	liveCtrl := ab.arms[0]
	liveGen := ab.membershipRevision
	ab.mu.RUnlock()
	ab.recordOutcome(liveCtrl, liveGen, "exp-life", N.NetworkTCP, "during.example", 5*time.Millisecond, 10*time.Millisecond, 20*time.Millisecond, 600, 200, tcpinfo.Snapshot{}, nil)

	// Rollback restores pre-commit drain state on treatment while preserving monotonic lifetime counters on control!
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	snapRB := ab.Snapshot()
	if !snapRB.Arms[2].Drained {
		t.Fatalf("rollback did not restore saved guardrail drain state: %+v", snapRB.Arms[2])
	}
	if snapRB.Arms[0].FlowsOK != 2 {
		t.Fatalf("rollback lost lifetime flowsOK for continuing control arm: got %d want 2", snapRB.Arms[0].FlowsOK)
	}

	// 3. Finding #15: Commit + Rollback triggered reference refresh notifications.
	deadline := time.Now().Add(time.Second)
	for notifyHits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if notifyHits.Load() < 2 {
		t.Fatalf("expected >=2 urlHistory notifications after commit+rollback, got %d", notifyHits.Load())
	}
}

func TestABTestNestedErrorRetriesOnGenerationChangeAndDeepAcyclicChain(t *testing.T) {
	leafGood := &leasedStubOut{stubOut: stubOut{tag: "leaf-good"}}
	outs := map[string]adapter.Outbound{"leaf-good": leafGood}
	mgr := &stubMgr{m: outs}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	logger := log.NewNOPFactory().Logger()

	// 1. Finding #7: Nested selection returns an ERROR right as parent commits a new generation -> must retry and succeed!
	var ab *Group
	var calls atomic.Int32
	failingNested := &genBumpNestedSelector{
		stubOut: stubOut{tag: "nested-err"},
		onSelect: func() (adapter.Outbound, func(), error) {
			if calls.Add(1) == 1 {
				nextOpts := Options{
					ExperimentID: "exp-err-retry",
					ControlArm:   "control",
					Arms: []ArmOptions{
						{Name: "control", Outbound: "leaf-good", Weight: 100},
						{Name: "nested", Outbound: "nested-err", Weight: 0},
					},
				}
				tx, err := ab.PrepareUpdate(nextOpts, mgr.Outbound)
				if err != nil {
					return nil, nil, err
				}
				if err := tx.Commit(); err != nil {
					return nil, nil, err
				}
				return nil, nil, errors.New("nested group has no selection after concurrent update")
			}
			return nil, nil, errors.New("unexpected second call")
		},
	}
	outs["nested-err"] = failingNested

	raw, err := New(ctx, nil, logger, "ab-err-retry", Options{
		ExperimentID: "exp-err-retry",
		ControlArm:   "control",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "leaf-good", Weight: 0},
			{Name: "nested", Outbound: "nested-err", Weight: 100},
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ab = raw.(*Group)
	_ = ab.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger))
	defer ab.Close()

	out, rel, err := ab.SelectForRoute(N.NetworkUDP, adapter.InboundContext{Domain: "udp-retry.example"})
	if err != nil {
		t.Fatalf("expected generation-change retry after nested error, got %v", err)
	}
	if out.Tag() != "leaf-good" {
		t.Fatalf("expected leaf-good after retry, got %s", out.Tag())
	}
	rel()

	// 2. Finding #14: Deep 20-hop acyclic nested selector chain MUST succeed (no arbitrary 16-hop ceiling).
	deepLeaf := &leasedStubOut{stubOut: stubOut{tag: "deep-leaf"}}
	deepOuts := map[string]adapter.Outbound{"deep-leaf": deepLeaf}
	deepMgr := &stubMgr{m: deepOuts}
	deepCtx := service.ContextWith[adapter.OutboundManager](context.Background(), deepMgr)
	prevTag := "deep-leaf"
	for i := 1; i <= 20; i++ {
		tag := "sel-" + string(rune('a'+i-1))
		rawSel, err := group.NewSelector(deepCtx, nil, logger, tag, option.SelectorOutboundOptions{
			Outbounds: []string{prevTag},
			Default:   prevTag,
		})
		if err != nil {
			t.Fatalf("NewSelector %s: %v", tag, err)
		}
		if err := rawSel.(*group.Selector).Start(adapter.StartStateStart, adapter.NewScope(deepCtx, logger)); err != nil {
			t.Fatalf("Start %s: %v", tag, err)
		}
		deepOuts[tag] = rawSel
		prevTag = tag
	}
	rawDeepAB, err := New(deepCtx, nil, logger, "ab-deep", Options{
		ExperimentID: "exp-deep",
		ControlArm:   "ctrl",
		Arms: []ArmOptions{
			{Name: "ctrl", Outbound: "deep-leaf", Weight: 0},
			{Name: "chain", Outbound: prevTag, Weight: 100},
		},
	})
	if err != nil {
		t.Fatalf("New ab-deep: %v", err)
	}
	deepAB := rawDeepAB.(*Group)
	_ = deepAB.Start(adapter.StartStateStart, adapter.NewScope(deepCtx, logger))
	defer deepAB.Close()

	deepOut, deepRel, err := deepAB.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "deep.example"})
	if err != nil {
		t.Fatalf("20-hop acyclic chain should succeed, got %v", err)
	}
	if deepOut.Tag() != "deep-leaf" {
		t.Fatalf("expected deep-leaf, got %s", deepOut.Tag())
	}
	deepRel()

	// 3. Finding #14 (shared visited path): synthetic cycle ab-cyc-1 -> ab-cyc-2 -> ab-cyc-1 returns error without stack overflow.
	cycOuts := map[string]adapter.Outbound{"leaf-c": deepLeaf}
	cycMgr := &stubMgr{m: cycOuts}
	cycCtx := service.ContextWith[adapter.OutboundManager](context.Background(), cycMgr)
	rawC1, _ := New(cycCtx, nil, logger, "ab-cyc-1", Options{
		ExperimentID: "exp-c1",
		ControlArm:   "ctrl",
		Arms:         []ArmOptions{{Name: "ctrl", Outbound: "leaf-c", Weight: 100}, {Name: "other", Outbound: "leaf-c", Weight: 0}},
	})
	_ = rawC1
	cycLeaf2 := &leasedStubOut{stubOut: stubOut{tag: "leaf-c2"}}
	cycOuts["leaf-c2"] = cycLeaf2
	rawCA, _ := New(cycCtx, nil, logger, "ab-cyc-a", Options{
		ExperimentID: "exp-ca",
		ControlArm:   "ctrl",
		Arms:         []ArmOptions{{Name: "ctrl", Outbound: "leaf-c", Weight: 0}, {Name: "next", Outbound: "leaf-c2", Weight: 100}},
	})
	rawCB, _ := New(cycCtx, nil, logger, "ab-cyc-b", Options{
		ExperimentID: "exp-cb",
		ControlArm:   "ctrl",
		Arms:         []ArmOptions{{Name: "ctrl", Outbound: "leaf-c", Weight: 0}, {Name: "next", Outbound: "leaf-c2", Weight: 100}},
	})
	cycA, cycB := rawCA.(*Group), rawCB.(*Group)
	_ = cycA.Start(adapter.StartStateStart, adapter.NewScope(cycCtx, logger))
	_ = cycB.Start(adapter.StartStateStart, adapter.NewScope(cycCtx, logger))
	defer cycA.Close()
	defer cycB.Close()
	// Wire a synthetic runtime cycle directly to verify data-plane shared visited guard terminates immediately.
	cycA.mu.Lock()
	cycA.arms[1].outbound = cycB
	cycA.arms[1].tag = "ab-cyc-b"
	cycA.mu.Unlock()
	cycB.mu.Lock()
	cycB.arms[1].outbound = cycA
	cycB.arms[1].tag = "ab-cyc-a"
	cycB.mu.Unlock()
	if _, _, err := cycA.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "loop.example"}); err == nil {
		t.Fatal("expected cycle detection error on recursive ab_test cycle")
	}
}

func TestABTestRound3SameTagReplacementAbsentArmRollbackRollupBuffersAndDrainExpiryNotify(t *testing.T) {
	ctrlV1 := &stubOut{tag: "ctrl"}
	ctrlV2 := &stubOut{tag: "ctrl"}
	treatV1 := &stubOut{tag: "treat"}
	treatV2 := &stubOut{tag: "treat"}
	altOut := &stubOut{tag: "alt"}
	outs := map[string]adapter.Outbound{
		"ctrl":  ctrlV1,
		"treat": treatV1,
		"alt":   altOut,
	}
	mgr := &stubMgr{m: outs}
	history := urltest.NewHistoryStorage()
	sub := observable.NewSubscriber[struct{}](16)
	history.AddUpdateHook(sub)
	defer func() {
		_ = sub.Close()
		_ = history.Close()
	}()
	var notifyHits atomic.Int32
	ch, done := sub.Subscription()
	go func() {
		for {
			select {
			case <-ch:
				notifyHits.Add(1)
			case <-done:
				return
			}
		}
	}()

	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	ctx = service.ContextWithPtr(ctx, history)
	logger := log.NewNOPFactory().Logger()

	guardOn := true
	initial := Options{
		ExperimentID: "exp-r3",
		ControlArm:   "control",
		BaselineArm:  "control",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "ctrl", Weight: 50},
			{Name: "treatment", Outbound: "treat", Weight: 50},
		},
		Guardrail: GuardrailOptions{
			Enabled:         &guardOn,
			MinFlows:        2,
			MaxErrorRate:    0.5,
			RollbackCooloff: 30 * 1_000_000, // 30ms
		},
	}
	raw, err := New(ctx, nil, logger, "ab-r3", initial)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ab := raw.(*Group)
	_ = ab.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger))
	defer ab.Close()

	// 1. Finding #10: Record pending TTFB & delivery samples BEFORE a weight hot update;
	// continuing arm MUST preserve pending buffers (not silently drop them).
	ab.mu.RLock()
	ctrlArm0 := ab.arms[0]
	treatArm0 := ab.arms[1]
	gen0 := ab.membershipRevision
	ab.mu.RUnlock()
	ab.recordOutcome(ctrlArm0, gen0, "exp-r3", N.NetworkTCP, "buf.example", 5*time.Millisecond, 40*time.Millisecond, 100*time.Millisecond, 128*1024, 1024, tcpinfo.Snapshot{}, nil)

	ramped := initial
	ramped.Arms = []ArmOptions{
		{Name: "control", Outbound: "ctrl", Weight: 80},
		{Name: "treatment", Outbound: "treat", Weight: 20},
	}
	txRamp, err := ab.PrepareUpdate(ramped, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate ramp: %v", err)
	}
	if err := txRamp.Commit(); err != nil {
		t.Fatalf("Commit ramp: %v", err)
	}
	ab.mu.RLock()
	keptTTFB := len(ab.arms[0].acct.ttfbMs)
	keptDelivery := len(ab.arms[0].acct.deliveryKbps)
	ab.mu.RUnlock()
	if keptTTFB != 1 || keptDelivery != 1 {
		t.Fatalf("hot update discarded pending rollup samples: ttfb=%d delivery=%d", keptTTFB, keptDelivery)
	}

	// 2. Finding #8: Temporarily remove treatment arm (swap to alt), close a pre-update
	// connection from treatArm0 while absent, then roll back -> flows/bytes preserved!
	removedTreat := ramped
	removedTreat.ExperimentID = "exp-other"
	removedTreat.Arms = []ArmOptions{
		{Name: "control", Outbound: "ctrl", Weight: 50},
		{Name: "alt", Outbound: "alt", Weight: 50},
	}
	txRemove, err := ab.PrepareUpdate(removedTreat, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate remove: %v", err)
	}
	if err := txRemove.Commit(); err != nil {
		t.Fatalf("Commit remove: %v", err)
	}
	ab.recordOutcome(treatArm0, gen0, "exp-r3", N.NetworkTCP, "absent.example", 5*time.Millisecond, 20*time.Millisecond, 50*time.Millisecond, 500, 200, tcpinfo.Snapshot{}, nil)
	if err := txRemove.Rollback(); err != nil {
		t.Fatalf("Rollback remove: %v", err)
	}
	if snap := ab.Snapshot(); snap.Arms[1].FlowsOK != 1 {
		t.Fatalf("rollback lost outcome recorded while treatment arm was absent: got %d want 1", snap.Arms[1].FlowsOK)
	}

	// 3. Finding #7: Same-tag replacement of control/treatment concrete outbound resets
	// stale drains and guardrail windows!
	ab.mu.Lock()
	ab.arms[1].drainedUntil = time.Now().Add(10 * time.Minute)
	ab.arms[1].drainReason = "ttfb_regression_vs_control"
	ab.arms[1].winErr = 5
	ab.mu.Unlock()

	outs["ctrl"] = ctrlV2
	outs["treat"] = treatV2
	txSameTag, err := ab.PrepareUpdate(ramped, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate same-tag replacement: %v", err)
	}
	if err := txSameTag.Commit(); err != nil {
		t.Fatalf("Commit same-tag replacement: %v", err)
	}
	snapSameTag := ab.Snapshot()
	if snapSameTag.Arms[1].Drained || snapSameTag.Arms[1].WinErr != 0 {
		t.Fatalf("same-tag replacement inherited stale guardrail state: %+v", snapSameTag.Arms[1])
	}

	// 4. Finding #12: Auto-drain triggers immediate notification AND drain expiry
	// automatically triggers a second ReferenceManager notification after cooloff!
	ab.mu.RLock()
	liveTreat := ab.arms[1]
	liveGen := ab.membershipRevision
	ab.mu.RUnlock()
	beforeDrainHits := notifyHits.Load()
	ab.recordOutcome(liveTreat, liveGen, "exp-r3", N.NetworkTCP, "err1.example", 5*time.Millisecond, 0, 5*time.Millisecond, 0, 0, tcpinfo.Snapshot{}, errors.New("boom"))
	ab.recordOutcome(liveTreat, liveGen, "exp-r3", N.NetworkTCP, "err2.example", 5*time.Millisecond, 0, 5*time.Millisecond, 0, 0, tcpinfo.Snapshot{}, errors.New("boom"))
	// Wait for BOTH auto-drain notification AND 30ms cooloff expiry notification.
	deadline := time.Now().Add(time.Second)
	for notifyHits.Load() < beforeDrainHits+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if notifyHits.Load() < beforeDrainHits+2 {
		t.Fatalf("expected >=2 notifications (drain + cooloff expiry), got delta=%d", notifyHits.Load()-beforeDrainHits)
	}
}

func TestABTestCommonModeMarginValidationSnapshotAndHotUpdate(t *testing.T) {
	ctx := context.Background()
	logger := log.NewNOPFactory().Logger()
	guardOn := true
	baseOpts := Options{
		ExperimentID: "exp-cm",
		ControlArm:   "control",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "out-a", Weight: 50},
			{Name: "candidate", Outbound: "out-b", Weight: 50},
		},
		Guardrail: GuardrailOptions{
			Enabled:          &guardOn,
			MinFlows:         10,
			MaxErrorRate:     0.2,
			CommonModeMargin: 0.08,
		},
	}
	raw, err := New(ctx, nil, logger, "ab-cm", baseOpts)
	if err != nil {
		t.Fatalf("New with valid common_mode_margin failed: %v", err)
	}
	g := raw.(*Group)
	if snap := g.Snapshot(); snap.GuardCommonModeMargin != 0.08 {
		t.Fatalf("expected snapshot GuardCommonModeMargin=0.08, got %v", snap.GuardCommonModeMargin)
	}

	for _, bad := range []float64{-0.01, 1.01, math.NaN(), math.Inf(1)} {
		badOpts := baseOpts
		badOpts.Guardrail.CommonModeMargin = bad
		if _, err := New(ctx, nil, logger, "ab-bad", badOpts); err == nil {
			t.Fatalf("expected New to reject invalid common_mode_margin=%v", bad)
		}
		if _, err := g.PrepareUpdate(badOpts, func(tag string) (adapter.Outbound, bool) {
			return &stubOut{tag: tag}, true
		}); err == nil {
			t.Fatalf("expected PrepareUpdate to reject invalid common_mode_margin=%v", bad)
		}
	}

	nextOpts := baseOpts
	nextOpts.Guardrail.CommonModeMargin = 0.15
	tx, err := g.PrepareUpdate(nextOpts, func(tag string) (adapter.Outbound, bool) {
		return &stubOut{tag: tag}, true
	})
	if err != nil {
		t.Fatalf("PrepareUpdate valid common_mode_margin: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if snap := g.Snapshot(); snap.GuardCommonModeMargin != 0.15 {
		t.Fatalf("expected committed GuardCommonModeMargin=0.15, got %v", snap.GuardCommonModeMargin)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if snap := g.Snapshot(); snap.GuardCommonModeMargin != 0.08 {
		t.Fatalf("expected rolled-back GuardCommonModeMargin=0.08, got %v", snap.GuardCommonModeMargin)
	}
}
