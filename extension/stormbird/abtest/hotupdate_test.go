package abtest

import (
	"context"
	"io"
	"errors"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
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
	g.arms[0].flowsOK, g.arms[0].winOK = 50, 20
	g.arms[1].flowsOK, g.arms[1].flowsErr, g.arms[1].winOK, g.arms[1].winErr = 5, 5, 5, 5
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
	// Indirect cycle check in fresh PrepareUpdate on ab-2 must also fail immediately.
	if _, err := ab2.PrepareUpdate(toAB1, resolve); err == nil {
		t.Fatal("expected PrepareUpdate to reject indirect cycle ab-2 -> ab-1 -> ab-2")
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

func (g *genBumpNestedSelector) All() []string                   { return []string{"leaf-gen1"} }
func (g *genBumpNestedSelector) Selected(string) adapter.Outbound { return nil }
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
