package tiersticky

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"
)

type stubOutboundMgr struct {
	mu sync.RWMutex
	m  map[string]adapter.Outbound
}

func (s *stubOutboundMgr) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (s *stubOutboundMgr) Outbounds() []adapter.Outbound {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]adapter.Outbound, 0, len(s.m))
	for _, v := range s.m {
		out = append(out, v)
	}
	return out
}
func (s *stubOutboundMgr) Outbound(tag string) (adapter.Outbound, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[tag]
	return v, ok
}
func (s *stubOutboundMgr) Default() adapter.Outbound { return nil }
func (s *stubOutboundMgr) Remove(tag string) error   { return nil }
func (s *stubOutboundMgr) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return nil
}
func (s *stubOutboundMgr) Tag(adapter.Outbound) (string, bool) { return "", false }

func TestTierStickyHotUpdateMembersParamsRollbackAndRace(t *testing.T) {
	leafA := newFakeOutbound("leaf-a")
	leafB := newFakeOutbound("leaf-b")
	leafC := newFakeOutbound("leaf-c")
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{
		"leaf-a": leafA,
		"leaf-b": leafB,
		"leaf-c": leafC,
	}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)

	initial := Options{
		Outbounds:              []string{"leaf-a", "leaf-b"},
		Default:                "leaf-a",
		Tiers:                  map[string]int{"leaf-a": 0, "leaf-b": 0},
		DispatchMode:           "p2c_weighted",
		DestinationStickiness:  badoption.Duration(30 * time.Second),
		StickySpillConcurrency: 1,
		Probe: ProbeOptions{
			Interval:  badoption.Duration(5 * time.Second),
			LazyTiers: true,
		},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "proxy-v2", initial)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	// Concurrent probes fold into the EWMA, so they must report the seeded value
	// for the preserved sample to stay exact.
	const seededRTT = 75 * time.Millisecond
	g.probeFn = func(_ context.Context, _ string, _ N.Dialer) (time.Duration, error) {
		return seededRTT, nil
	}
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := g.Start(adapter.StartStateStarted, scope); err != nil {
		t.Fatalf("StartStarted: %v", err)
	}
	defer g.Close()

	if !slices.Equal(g.Dependencies(), []string{"leaf-a", "leaf-b"}) {
		t.Fatalf("initial Dependencies() = %v, want [leaf-a leaf-b]", g.Dependencies())
	}

	// Seed EWMA on leaf-b and a sticky entry on a dedicated host never dialed by concurrent workers.
	g.mu.Lock()
	g.leaves["leaf-b"].tcp.ewmaMillis = 75
	g.leaves["leaf-b"].tcp.hasSample = true
	g.sticky["removed-leaf-only.example"] = stickyEntry{tag: "leaf-a", expiresAt: time.Now().Add(time.Minute)}
	lsB := g.leaves["leaf-b"]
	g.mu.Unlock()

	// Telemetry dir change must fail closed.
	bad := initial
	bad.Telemetry.Dir = "other-dir"
	if _, err := g.PrepareUpdate(bad, mgr.Outbound); !errors.Is(err, ErrHotUpdateIneligible) {
		t.Fatalf("expected ErrHotUpdateIneligible, got %v", err)
	}

	// Concurrent selection, probes, and post-write errors while hot-updating failureWindow and members.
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
					_, rel, _ := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "example.com"})
					if rel != nil {
						rel()
					}
					g.recordPostWriteError(lsB, N.NetworkTCP, "err.example", errors.New("reset"))
					_, _ = g.URLTest(context.Background())
					_ = g.Snapshot()
					_ = g.All()
					_ = g.Dependencies()
				}
			}
		}()
	}

	updated := initial
	updated.Outbounds = []string{"leaf-b", "leaf-c"}
	updated.Default = "leaf-b"
	updated.Tiers = map[string]int{"leaf-b": 0, "leaf-c": 1}
	updated.StickySpillConcurrency = 4
	updated.Failover.FailureWindow = badoption.Duration(45 * time.Second)

	tx, err := g.PrepareUpdate(updated, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Verify members, Dependencies(), preserved EWMA on leaf-b, pruned sticky entry for leaf-a, and spill=4.
	if !slices.Equal(g.All(), []string{"leaf-b", "leaf-c"}) {
		t.Fatalf("All() = %v, want [leaf-b leaf-c]", g.All())
	}
	if !slices.Equal(g.Dependencies(), []string{"leaf-b", "leaf-c"}) {
		t.Fatalf("Dependencies() = %v, want [leaf-b leaf-c]", g.Dependencies())
	}
	g.mu.RLock()
	keptB := g.leaves["leaf-b"] == lsB
	ewmaB := lsB.tcp.ewmaMillis
	spill := g.stickySpillConcurrency
	_, staleSticky := g.sticky["removed-leaf-only.example"]
	g.mu.RUnlock()
	if !keptB || ewmaB != 75 || spill != 4 || staleSticky {
		t.Fatalf("post-commit state mismatch: keptB=%v ewmaB=%v spill=%d staleSticky=%v", keptB, ewmaB, spill, staleSticky)
	}

	// Rollback must restore leaf-a/leaf-b, Dependencies(), spill=1, and sticky map.
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	close(stop)
	wg.Wait()

	if !slices.Equal(g.All(), []string{"leaf-a", "leaf-b"}) {
		t.Fatalf("All() after rollback = %v, want [leaf-a leaf-b]", g.All())
	}
	if !slices.Equal(g.Dependencies(), []string{"leaf-a", "leaf-b"}) {
		t.Fatalf("Dependencies() after rollback = %v, want [leaf-a leaf-b]", g.Dependencies())
	}
	g.mu.RLock()
	spillAfter := g.stickySpillConcurrency
	_, restoredSticky := g.sticky["removed-leaf-only.example"]
	g.mu.RUnlock()
	if spillAfter != 1 || !restoredSticky {
		t.Fatalf("post-rollback state mismatch: spill=%d restoredSticky=%v", spillAfter, restoredSticky)
	}
}

func TestTierStickyRejectsSelfAndNestedGroups(t *testing.T) {
	leafA := newFakeOutbound("leaf-a")
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{"leaf-a": leafA}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	logger := log.NewNOPFactory().Logger()

	// Self-reference rejected at construction.
	if _, err := New(ctx, nil, logger, "self-ts", Options{Outbounds: []string{"self-ts"}}); err == nil {
		t.Fatal("expected New to reject self-reference")
	}

	selRaw, err := group.NewSelector(ctx, nil, logger, "nested-sel", option.SelectorOutboundOptions{Outbounds: []string{"leaf-a"}})
	if err != nil {
		t.Fatalf("NewSelector: %v", err)
	}
	sel := selRaw.(*group.Selector)
	if err := sel.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger)); err != nil {
		t.Fatalf("Selector.Start: %v", err)
	}
	mgr.m["nested-sel"] = sel

	// Nested group rejected at Start.
	badRaw, err := New(ctx, nil, logger, "ts-nested", Options{Outbounds: []string{"nested-sel"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := badRaw.(*Group).Start(adapter.StartStateStart, adapter.NewScope(ctx, logger)); err == nil {
		t.Fatal("expected Start to reject nested OutboundGroup")
	}

	// Self-reference and nested group rejected at PrepareUpdate.
	raw, err := New(ctx, nil, logger, "ts-flat", Options{Outbounds: []string{"leaf-a"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	if err := g.Start(adapter.StartStateStart, adapter.NewScope(ctx, logger)); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	if _, err := g.PrepareUpdate(Options{Outbounds: []string{"ts-flat"}}, mgr.Outbound); err == nil {
		t.Fatal("expected PrepareUpdate to reject self-reference")
	}
	if _, err := g.PrepareUpdate(Options{Outbounds: []string{"nested-sel"}}, mgr.Outbound); err == nil {
		t.Fatal("expected PrepareUpdate to reject nested OutboundGroup")
	}
}

func TestTierStickyTCPOnlyPreservesHealthyFailoverAndHealthAwareReselection(t *testing.T) {
	leafA := newFakeOutbound("leaf-a", N.NetworkTCP)
	leafB := newFakeOutbound("leaf-b", N.NetworkTCP)
	leafC := newFakeOutbound("leaf-c", N.NetworkTCP)
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{
		"leaf-a": leafA,
		"leaf-b": leafB,
		"leaf-c": leafC,
	}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	opts := Options{
		Outbounds: []string{"leaf-a", "leaf-b", "leaf-c"},
		Default:   "leaf-a",
		Tiers:     map[string]int{"leaf-a": 0, "leaf-b": 0, "leaf-c": 0},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "ts-tcp-only", opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	if err := g.Start(adapter.StartStateStart, adapter.NewScope(ctx, log.NewNOPFactory().Logger())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	// Eject default leaf-a and fail over to leaf-b (selectedUDP is nil because TCP-only).
	g.mu.Lock()
	g.leaves["leaf-a"].tcp.ejectedUntil = time.Now().Add(5 * time.Minute)
	g.selectedTCP = g.leaves["leaf-b"]
	g.mu.Unlock()

	// Tuning-only update must NOT reset selectedTCP back to ejected leaf-a even though selectedUDP == nil.
	tuning := opts
	tuning.StickySpillConcurrency = 3
	tx1, err := g.PrepareUpdate(tuning, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate tuning: %v", err)
	}
	if err := tx1.Commit(); err != nil {
		t.Fatalf("Commit tuning: %v", err)
	}
	if sel := g.Selected(N.NetworkTCP); sel == nil || sel.Tag() != "leaf-b" {
		t.Fatalf("expected healthy failover leaf-b preserved, got %v", sel)
	}

	// Removing active leaf-b must pick healthy leaf-c instead of ejected Default leaf-a.
	removeB := tuning
	removeB.Outbounds = []string{"leaf-a", "leaf-c"}
	removeB.Tiers = map[string]int{"leaf-a": 0, "leaf-c": 0}
	tx2, err := g.PrepareUpdate(removeB, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate removeB: %v", err)
	}
	if err := tx2.Commit(); err != nil {
		t.Fatalf("Commit removeB: %v", err)
	}
	if sel := g.Selected(N.NetworkTCP); sel == nil || sel.Tag() != "leaf-c" {
		t.Fatalf("expected health-aware replacement leaf-c, got %v", sel)
	}

	// Stale rollback of tx1 must fail with ErrMembershipConflict and leave tx2 intact.
	if err := tx1.Rollback(); !errors.Is(err, group.ErrMembershipConflict) {
		t.Fatalf("expected ErrMembershipConflict on stale rollback, got %v", err)
	}
	if !slices.Equal(g.All(), []string{"leaf-a", "leaf-c"}) {
		t.Fatalf("stale rollback altered live members: %v", g.All())
	}
}

func TestTierStickyRetiredProbeIgnoredAndConfirmPendingReset(t *testing.T) {
	leafA := newFakeOutbound("leaf-a")
	leafB := newFakeOutbound("leaf-b")
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{"leaf-a": leafA, "leaf-b": leafB}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	opts := Options{
		Outbounds: []string{"leaf-a", "leaf-b"},
		Default:   "leaf-a",
		Tiers:     map[string]int{"leaf-a": 0, "leaf-b": 0},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "ts-probe", opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	if err := g.Start(adapter.StartStateStart, adapter.NewScope(ctx, log.NewNOPFactory().Logger())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	g.mu.Lock()
	retiredA := g.leaves["leaf-a"]
	oldB := g.leaves["leaf-b"]
	oldB.tcp.confirmToken = 99
	g.commonModeFrozen = true
	g.mu.Unlock()

	// Remove leaf-a and change leaf-b's tier (forcing a cloned *leafState).
	updated := opts
	updated.Outbounds = []string{"leaf-b"}
	updated.Default = "leaf-b"
	updated.Tiers = map[string]int{"leaf-b": 1}
	tx, err := g.PrepareUpdate(updated, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Late probe result from retired leaf-a must NOT clear commonModeFrozen.
	g.applyProbeResult(retiredA, 0, retiredA.activationGen, "", 0, 10*time.Millisecond, nil)
	g.mu.RLock()
	frozen := g.commonModeFrozen
	newConfirmPending := g.leaves["leaf-b"].tcp.confirmToken != 0
	g.mu.RUnlock()
	if !frozen {
		t.Fatal("retired probe cleared live commonModeFrozen")
	}
	if newConfirmPending {
		t.Fatal("cloned leafState kept stale confirmPending=true")
	}
}

type detourStubOutbound struct {
	*fakeOutbound
	deps []string
}

func (d *detourStubOutbound) Dependencies() []string { return d.deps }

func TestTierStickyRejectsLeafDetourCyclesStandalone(t *testing.T) {
	leafA := newFakeOutbound("leaf-a")
	directDetour := &detourStubOutbound{fakeOutbound: newFakeOutbound("socks-direct"), deps: []string{"ts-detour"}}
	hop := &detourStubOutbound{fakeOutbound: newFakeOutbound("hop-mid"), deps: []string{"ts-detour"}}
	indirectDetour := &detourStubOutbound{fakeOutbound: newFakeOutbound("socks-indirect"), deps: []string{"hop-mid"}}
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{
		"leaf-a":         leafA,
		"socks-direct":   directDetour,
		"hop-mid":        hop,
		"socks-indirect": indirectDetour,
	}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "ts-detour", Options{Outbounds: []string{"leaf-a"}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	if err := g.Start(adapter.StartStateStart, adapter.NewScope(ctx, log.NewNOPFactory().Logger())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	tx1, err := g.PrepareUpdate(Options{Outbounds: []string{"leaf-a", "socks-direct"}}, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate direct: %v", err)
	}
	if err := tx1.Commit(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for direct detour cycle, got %v", err)
	}

	tx2, err := g.PrepareUpdate(Options{Outbounds: []string{"leaf-a", "socks-indirect"}}, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate indirect: %v", err)
	}
	if err := tx2.Commit(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for indirect detour cycle, got %v", err)
	}
	if !slices.Equal(g.All(), []string{"leaf-a"}) {
		t.Fatalf("rejected detour updates mutated members: %v", g.All())
	}
}

func TestTierStickyFailClosedExitPinCarriedAndEnforcedOnHotUpdate(t *testing.T) {
	jp1 := newFakeOutbound("jp-1")
	jp2 := newFakeOutbound("jp-2")
	us1 := newFakeOutbound("us-1")
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{"jp-1": jp1, "jp-2": jp2, "us-1": us1}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)

	allowDeg := false
	initial := Options{
		Outbounds:            []string{"jp-1", "jp-2", "us-1"},
		Default:              "jp-1",
		AllowExitDegradation: &allowDeg,
		Tiers:                map[string]int{"jp-1": 0, "jp-2": 0, "us-1": 0},
		FailureDomains: map[string]FailureDomainOptions{
			"jp-1": {Exit: "exit-jp"},
			"jp-2": {Exit: "exit-jp"},
			"us-1": {Exit: "exit-us"},
		},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "ts-pin", initial)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	if err := g.Start(adapter.StartStateStart, adapter.NewScope(ctx, log.NewNOPFactory().Logger())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	// Pin TCP to exit-jp (jp-1) and UDP independently to exit-us (us-1).
	g.mu.Lock()
	g.selectedTCP = g.leaves["jp-1"]
	g.selectedUDP = g.leaves["us-1"]
	g.mu.Unlock()

	// Removing jp-1 while putting us-1 first MUST still keep TCP pinned to exit-jp (jp-2)
	// and preserve UDP on us-1.
	next := initial
	next.Outbounds = []string{"us-1", "jp-2"}
	next.Default = "us-1"
	tx, err := g.PrepareUpdate(next, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate carry pin: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit carry pin: %v", err)
	}
	if selTCP := g.Selected(N.NetworkTCP); selTCP == nil || selTCP.Tag() != "jp-2" {
		t.Fatalf("expected TCP to stay on exit-jp (jp-2), got %v", selTCP)
	}
	if selUDP := g.Selected(N.NetworkUDP); selUDP == nil || selUDP.Tag() != "us-1" {
		t.Fatalf("expected UDP to stay on exit-us (us-1), got %v", selUDP)
	}

	// Removing the last exit-jp leaf while allow_exit_degradation=false MUST fail preflight!
	dropJP := next
	dropJP.Outbounds = []string{"us-1"}
	dropJP.Default = "us-1"
	txDrop, err := g.PrepareUpdate(dropJP, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate dropJP: %v", err)
	}
	if err := txDrop.Commit(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid when pinned exit removed, got %v", err)
	}
	if selTCP := g.Selected(N.NetworkTCP); selTCP == nil || selTCP.Tag() != "jp-2" {
		t.Fatalf("rejected update mutated TCP selection: %v", selTCP)
	}
}

func TestTierStickyMetadataEditPreservesSelectionAndInflightAccounting(t *testing.T) {
	leafA := newFakeOutbound("leaf-a")
	leafB := newFakeOutbound("leaf-b")
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{"leaf-a": leafA, "leaf-b": leafB}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)

	initial := Options{
		Outbounds:              []string{"leaf-a", "leaf-b"},
		Default:                "leaf-a",
		DispatchMode:           "p2c_weighted",
		DestinationStickiness:  badoption.Duration(time.Minute),
		StickySpillConcurrency: 1,
		Tiers:                  map[string]int{"leaf-a": 0, "leaf-b": 0},
		FailureDomains: map[string]FailureDomainOptions{
			"leaf-a": {Exit: "exit-jp", Entry: "entry-1"},
			"leaf-b": {Exit: "exit-jp", Entry: "entry-2"},
		},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "ts-meta", initial)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	if err := g.Start(adapter.StartStateStart, adapter.NewScope(ctx, log.NewNOPFactory().Logger())); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	// Open a live flow on leaf-a so inflight=1 and sticky pins "meta.example" to leaf-a.
	g.mu.Lock()
	oldLeaf := g.leaves["leaf-a"]
	g.putStickyLocked("meta.example", "leaf-a", g.now().Add(time.Minute))
	g.mu.Unlock()
	out, rel, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "meta.example"})
	if err != nil {
		t.Fatalf("SelectForRoute: %v", err)
	}
	conn, err := out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	rel()
	defer conn.Close()

	// Edit only non-exit metadata (Ingress label) on leaf-a.
	edited := initial
	edited.FailureDomains = map[string]FailureDomainOptions{
		"leaf-a": {Exit: "exit-jp", Entry: "entry-1-renamed"},
		"leaf-b": {Exit: "exit-jp", Entry: "entry-2"},
	}
	tx, err := g.PrepareUpdate(edited, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate metadata: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit metadata: %v", err)
	}

	// Active selection stays on leaf-a AND inflight count on the dialed leaf remains 1 (not reset to 0).
	if sel := g.Selected(N.NetworkTCP); sel == nil || sel.Tag() != "leaf-a" {
		t.Fatalf("metadata edit reset selectedTCP to %v", sel)
	}
	dialedTag := out.Tag()
	g.mu.RLock()
	updatedLeaf := g.leaves[dialedTag]
	inflightAfter := updatedLeaf.inflight.Load()
	g.mu.RUnlock()
	if inflightAfter != 1 {
		t.Fatalf("metadata edit lost inflight count on %s: got %d want 1", dialedTag, inflightAfter)
	}

	if updatedLeaf == oldLeaf || updatedLeaf.inflight != oldLeaf.inflight {
		t.Fatal("metadata edit did not replace leaf while sharing inflight accounting")
	}
	assertInflight(t, updatedLeaf, map[string]int64{"meta.example": 1})
	before := g.Snapshot().Stickiness
	spill, releaseSpill, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "meta.example"})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseSpill()
	if spill.Tag() != "leaf-b" || g.Snapshot().Stickiness.SpillConcurrency != before.SpillConcurrency+1 {
		t.Fatal("metadata edit lost the sticky spill threshold for the live connection")
	}

	// Closing the pre-update connection decrements the shared counter back to 0.
	_ = conn.Close()
	g.mu.RLock()
	inflightClosed := g.leaves[dialedTag].inflight.Load()
	g.mu.RUnlock()
	if inflightClosed != 0 {
		t.Fatalf("closing pre-update conn did not decrement shared inflight: got %d want 0", inflightClosed)
	}
	assertInflight(t, updatedLeaf, nil)
	assertInflight(t, oldLeaf, nil)
}

func TestTierStickyConcurrentProbePolicyAndConfirmIsolation(t *testing.T) {
	leafA1 := newFakeOutbound("leaf-a")
	leafA2 := newFakeOutbound("leaf-a")
	leafB := newFakeOutbound("leaf-b")
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{"leaf-a": leafA1, "leaf-b": leafB}}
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
	opts := Options{
		Outbounds: []string{"leaf-a", "leaf-b"},
		Default:   "leaf-a",
		Tiers:     map[string]int{"leaf-a": 0, "leaf-b": 0},
		Probe: ProbeOptions{
			URL:      "https://probe-v1.example/generate_204",
			Interval: badoption.Duration(time.Hour),
			Timeout:  badoption.Duration(2 * time.Second),
		},
		Failover: FailoverOptions{
			PassiveConfirmHosts: 1,
		},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "ts-probe-gen", opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)

	probeStarted := make(chan string, 4)
	probeRelease := make(chan struct{})
	g.probeFn = func(_ context.Context, probeURL string, d N.Dialer) (time.Duration, error) {
		probeStarted <- probeURL
		<-probeRelease
		return 15 * time.Millisecond, nil
	}
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := g.Start(adapter.StartStateStarted, scope); err != nil {
		t.Fatalf("StartStarted: %v", err)
	}
	defer g.Close()

	// 1. Start a channel-controlled URLTest under probe-v1, eject leaf-b, and change probe.url to probe-v2 mid-probe.
	urlTestDone := make(chan map[string]uint16, 1)
	go func() {
		res, _ := g.URLTest(context.Background())
		urlTestDone <- res
	}()
	// Wait for both probes (leaf-a and leaf-b) to enter probeFn.
	for range 2 {
		select {
		case <-probeStarted:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for URLTest probes to start")
		}
	}

	g.mu.Lock()
	g.leaves["leaf-b"].tcp.ejectedUntil = time.Now().Add(5 * time.Minute)
	g.mu.Unlock()

	optsV2 := opts
	optsV2.Probe.URL = "https://probe-v2.example/generate_204"
	txPolicy, err := g.PrepareUpdate(optsV2, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate probe URL: %v", err)
	}
	if err := txPolicy.Commit(); err != nil {
		t.Fatalf("Commit probe URL: %v", err)
	}

	// Release the stale probe-v1 calls: they must NOT clear leaf-b's ejection OR appear in URLTest results!
	close(probeRelease)
	res := <-urlTestDone
	if len(res) != 0 {
		t.Fatalf("stale probe-v1 results leaked into URLTest map: %v", res)
	}
	g.mu.RLock()
	stillEjected := !g.leaves["leaf-b"].tcp.ejectedUntil.IsZero()
	g.mu.RUnlock()
	if !stillEjected {
		t.Fatal("stale probe-v1 success cleared ejection after probe.url changed")
	}

	// 2. Confirm probe bound to retired leaf-a1 must NOT probe replacement leaf-a2, and rollback must clear confirmPending.
	var probedA2 atomic.Int32
	confirmStarted := make(chan struct{}, 2)
	confirmRelease := make(chan struct{})
	g.probeFn = func(_ context.Context, _ string, d N.Dialer) (time.Duration, error) {
		if d == leafA2 {
			probedA2.Add(1)
		}
		select {
		case confirmStarted <- struct{}{}:
		default:
		}
		<-confirmRelease
		return 10 * time.Millisecond, nil
	}

	g.mu.RLock()
	origA1 := g.leaves["leaf-a"]
	g.mu.RUnlock()
	g.recordPostWriteError(origA1, N.NetworkTCP, "broken.example", errors.New("reset"))
	select {
	case <-confirmStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for confirmation probe on leaf-a1")
	}

	// Replace leaf-a with leafA2 while leaf-a1's confirmation probe is still running.
	mgr.mu.Lock()
	mgr.m["leaf-a"] = leafA2
	mgr.mu.Unlock()
	txSwap, err := g.PrepareUpdate(optsV2, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate swap leaf-a: %v", err)
	}
	if err := txSwap.Commit(); err != nil {
		t.Fatalf("Commit swap leaf-a: %v", err)
	}
	close(confirmRelease)

	// Wait briefly for in-flight probe completion, then roll back to origA1 and verify confirmPending is false.
	time.Sleep(30 * time.Millisecond)
	if err := txSwap.Rollback(); err != nil {
		t.Fatalf("Rollback swap leaf-a: %v", err)
	}
	if probedA2.Load() != 0 {
		t.Fatalf("retired confirmation probe leaked onto replacement leaf-a2: count=%d", probedA2.Load())
	}
	g.mu.RLock()
	restoredPending := g.leaves["leaf-a"].tcp.confirmToken != 0
	g.mu.RUnlock()
	if restoredPending {
		t.Fatal("rollback restored leaf-a1 with stale confirmPending=true")
	}

	deadline := time.Now().Add(time.Second)
	for notifyHits.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if notifyHits.Load() < 3 {
		t.Fatalf("expected >=3 reference notifications across commits+rollback, got %d", notifyHits.Load())
	}
}

func TestTierStickyRound3ProbeGenConfirmTokenURLTestEarlySuccessIntervalWakeAndUDPStickiness(t *testing.T) {
	leafA1 := newFakeOutbound("leaf-a")
	leafA2 := newFakeOutbound("leaf-a")
	leafB := newFakeOutbound("leaf-b")
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{"leaf-a": leafA1, "leaf-b": leafB}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)

	// 1. Finding #2: Staged-only resolver must still consult g.outboundMgr for transitive hops
	// AND fail closed if a hop cannot be resolved anywhere.
	existingHop := &detourStubOutbound{fakeOutbound: newFakeOutbound("existing-hop"), deps: []string{"ts-r3"}}
	mgr.m["existing-hop"] = existingHop
	stagedCyclic := &detourStubOutbound{fakeOutbound: newFakeOutbound("staged-cyc"), deps: []string{"existing-hop"}}
	stagedMissing := &detourStubOutbound{fakeOutbound: newFakeOutbound("staged-miss"), deps: []string{"nowhere-hop"}}

	opts := Options{
		Outbounds: []string{"leaf-a", "leaf-b"},
		Default:   "leaf-a",
		Tiers:     map[string]int{"leaf-a": 0, "leaf-b": 0},
		Probe: ProbeOptions{
			URL:      "https://probe-v1.example/generate_204",
			Interval: badoption.Duration(time.Hour),
			Timeout:  badoption.Duration(2 * time.Second),
		},
		Failover: FailoverOptions{PassiveConfirmHosts: 1},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "ts-r3", opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	g.probeFn = func(_ context.Context, _ string, _ N.Dialer) (time.Duration, error) {
		return 10 * time.Millisecond, nil
	}
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := g.Start(adapter.StartStateStarted, scope); err != nil {
		t.Fatalf("StartStarted: %v", err)
	}
	defer g.Close()

	// Staged-only resolver does NOT include existing-hop; ResolveOutbound must fall back to g.outboundMgr!
	stagedOnly := func(tag string) (adapter.Outbound, bool) {
		switch tag {
		case "leaf-a":
			return leafA1, true
		case "staged-cyc":
			return stagedCyclic, true
		case "staged-miss":
			return stagedMissing, true
		default:
			return nil, false
		}
	}
	txCyc, err := g.PrepareUpdate(Options{Outbounds: []string{"leaf-a", "staged-cyc"}}, stagedOnly)
	if err != nil {
		t.Fatalf("PrepareUpdate staged-cyc: %v", err)
	}
	if err := txCyc.Commit(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid via g.outboundMgr transitive hop, got %v", err)
	}
	txMiss, err := g.PrepareUpdate(Options{Outbounds: []string{"leaf-a", "staged-miss"}}, stagedOnly)
	if err != nil {
		t.Fatalf("PrepareUpdate staged-miss: %v", err)
	}
	if err := txMiss.Commit(); !errors.Is(err, group.ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for unresolvable transitive hop, got %v", err)
	}

	// 2. Finding #4: Blocked probe on leaf-a1 -> replace leaf-a1 with leaf-a2 -> rollback restores leaf-a1
	// -> eject leaf-a1 -> release blocked probe -> MUST NOT clear leaf-a1's ejection!
	blockedStarted := make(chan struct{}, 2)
	blockedRelease := make(chan struct{})
	g.probeFn = func(_ context.Context, _ string, d N.Dialer) (time.Duration, error) {
		if d == leafA1 {
			select {
			case blockedStarted <- struct{}{}:
			default:
			}
			<-blockedRelease
		}
		return 10 * time.Millisecond, nil
	}
	probeDone := make(chan map[string]uint16, 1)
	go func() {
		res, _ := g.probeTagsScoped(context.Background(), []string{"leaf-a"}, true, "manual")
		probeDone <- res
	}()
	select {
	case <-blockedStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for blocked probe on leaf-a1")
	}

	mgr.mu.Lock()
	mgr.m["leaf-a"] = leafA2
	mgr.mu.Unlock()
	txReplace, err := g.PrepareUpdate(opts, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate replace: %v", err)
	}
	if err := txReplace.Commit(); err != nil {
		t.Fatalf("Commit replace: %v", err)
	}
	if err := txReplace.Rollback(); err != nil {
		t.Fatalf("Rollback replace: %v", err)
	}
	// Eject restored leaf-a1 before releasing the pre-retirement probe!
	g.mu.Lock()
	g.leaves["leaf-a"].tcp.ejectedUntil = time.Now().Add(5 * time.Minute)
	g.mu.Unlock()
	close(blockedRelease)
	staleRes := <-probeDone
	if len(staleRes) != 0 {
		t.Fatalf("retired-then-restored probe leaked into result map: %v", staleRes)
	}
	g.mu.RLock()
	stillEjected := !g.leaves["leaf-a"].tcp.ejectedUntil.IsZero()
	g.mu.RUnlock()
	if !stillEjected {
		t.Fatal("pre-retirement probe cleared ejection after rollback restored same pointer")
	}
	g.mu.Lock()
	g.leaves["leaf-a"].tcp.ejectedUntil = time.Time{}
	g.mu.Unlock()

	// 3. Finding #5: Unrelated URLTest completing while confirmation probe is running MUST NOT clear confirmToken!
	confirmStarted := make(chan struct{}, 2)
	confirmRelease := make(chan struct{})
	var confirmCount atomic.Int32
	g.probeFn = func(_ context.Context, _ string, d N.Dialer) (time.Duration, error) {
		if d == leafB {
			if confirmCount.Add(1) == 1 {
				confirmStarted <- struct{}{}
				<-confirmRelease
			}
		}
		return 10 * time.Millisecond, nil
	}
	g.mu.RLock()
	lsB := g.leaves["leaf-b"]
	g.mu.RUnlock()
	g.recordPostWriteError(lsB, N.NetworkTCP, "h1.example", errors.New("reset"))
	select {
	case <-confirmStarted:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for confirmation probe")
	}
	// Run an unrelated manual URLTest on leaf-b while confirmation is blocked.
	_, _ = g.probeTagsScoped(context.Background(), []string{"leaf-b"}, true, "manual")
	g.mu.RLock()
	tokStillSet := lsB.tcp.confirmToken != 0
	g.mu.RUnlock()
	if !tokStillSet {
		t.Fatal("unrelated manual probe cleared active confirmation token")
	}
	close(confirmRelease)

	// 4. Finding #6: Early-success Worker 1 in URLTest must be excluded if hot update changes probe.url while Worker 2 is blocked!
	worker1Done := make(chan struct{}, 1)
	worker2Started := make(chan struct{}, 1)
	worker2Release := make(chan struct{})
	g.probeFn = func(_ context.Context, _ string, d N.Dialer) (time.Duration, error) {
		if d == leafA1 {
			select {
			case worker1Done <- struct{}{}:
			default:
			}
			return 5 * time.Millisecond, nil
		}
		select {
		case worker2Started <- struct{}{}:
		default:
		}
		<-worker2Release
		return 10 * time.Millisecond, nil
	}
	batchDone := make(chan map[string]uint16, 1)
	go func() {
		res, _ := g.URLTest(context.Background())
		batchDone <- res
	}()
	select {
	case <-worker1Done:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for worker1")
	}
	select {
	case <-worker2Started:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for worker2")
	}
	time.Sleep(15 * time.Millisecond) // let worker1 record its early success
	optsV2 := opts
	optsV2.Probe.URL = "https://probe-v2.example/generate_204"
	txURL, err := g.PrepareUpdate(optsV2, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate probe URL: %v", err)
	}
	if err := txURL.Commit(); err != nil {
		t.Fatalf("Commit probe URL: %v", err)
	}
	close(worker2Release)
	earlyRes := <-batchDone
	if len(earlyRes) != 0 {
		t.Fatalf("URLTest returned early-success entry from superseded probe policy: %v", earlyRes)
	}

	// 5. Finding #9: Shortening probe.interval from 1h to 15ms wakes probeLoop immediately!
	var wokeProbes atomic.Int32
	g.probeFn = func(_ context.Context, _ string, _ N.Dialer) (time.Duration, error) {
		wokeProbes.Add(1)
		return 5 * time.Millisecond, nil
	}
	g.lastActive.Store(time.Now().UnixNano())
	optsFast := optsV2
	optsFast.Probe.Interval = badoption.Duration(15 * time.Millisecond)
	txFast, err := g.PrepareUpdate(optsFast, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate fast interval: %v", err)
	}
	if err := txFast.Commit(); err != nil {
		t.Fatalf("Commit fast interval: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for wokeProbes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if wokeProbes.Load() == 0 {
		t.Fatal("shortening probe.interval did not wake probeLoop")
	}
}

func TestTierStickyFailClosedTCPPinPreservesUDPStickiness(t *testing.T) {
	// Finding #13: With different fail-closed TCP (exit-jp) and UDP (exit-us) exits,
	// hot updating parameters must NOT delete valid UDP sticky entries.
	jp1 := newFakeOutbound("jp-1")
	us1 := newFakeOutbound("us-1")
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{"jp-1": jp1, "us-1": us1}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	allowDeg := false
	opts := Options{
		Outbounds:             []string{"jp-1", "us-1"},
		Default:               "jp-1",
		AllowExitDegradation:  &allowDeg,
		DestinationStickiness: badoption.Duration(time.Minute),
		FailureDomains: map[string]FailureDomainOptions{
			"jp-1": {Exit: "exit-jp"},
			"us-1": {Exit: "exit-us"},
		},
	}
	raw, _ := New(ctx, nil, log.NewNOPFactory().Logger(), "ts-udp-sticky", opts)
	g := raw.(*Group)
	_ = g.Start(adapter.StartStateStart, adapter.NewScope(ctx, log.NewNOPFactory().Logger()))
	defer g.Close()

	g.mu.Lock()
	g.selectedTCP = g.leaves["jp-1"]
	g.selectedUDP = g.leaves["us-1"]
	g.sticky["udp-only.example"] = stickyEntry{tag: "us-1", expiresAt: time.Now().Add(time.Minute)}
	g.mu.Unlock()

	next := opts
	next.StickySpillConcurrency = 4
	tx, err := g.PrepareUpdate(next, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	g.mu.RLock()
	_, keptUDP := g.sticky["udp-only.example"]
	g.mu.RUnlock()
	if !keptUDP {
		t.Fatal("TCP exit pin pruned valid UDP sticky entry for retained us-1")
	}
}

func TestHotUpdateRejectsExitPolicyChange(t *testing.T) {
	a := newFakeOutbound("ovh-a")
	b := newFakeOutbound("bare-b")
	allowFalse := false
	allowTrue := true
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds:            []string{"ovh-a", "bare-b"},
		Tiers:                map[string]int{"ovh-a": 0, "bare-b": 1},
		FailureDomains:       map[string]FailureDomainOptions{"ovh-a": {Exit: "ovh"}, "bare-b": {Exit: ""}},
		RequiredExit:         "ovh",
		AllowExitDegradation: &allowFalse,
	})
	defer cleanup()

	resolve := func(tag string) (adapter.Outbound, bool) {
		switch tag {
		case "ovh-a":
			return a, true
		case "bare-b":
			return b, true
		default:
			return nil, false
		}
	}
	// Changing allow_exit_degradation or required_exit MUST be rejected as ineligible for L1 hot-update.
	if _, err := g.PrepareUpdate(Options{
		Outbounds:            []string{"ovh-a", "bare-b"},
		Tiers:                map[string]int{"ovh-a": 0, "bare-b": 1},
		FailureDomains:       map[string]FailureDomainOptions{"ovh-a": {Exit: "ovh"}, "bare-b": {Exit: ""}},
		AllowExitDegradation: &allowTrue,
	}, resolve); !errors.Is(err, ErrHotUpdateIneligible) {
		t.Fatalf("expected ErrHotUpdateIneligible when relaxing allow_exit_degradation, got %v", err)
	}
	if _, err := g.PrepareUpdate(Options{
		Outbounds:            []string{"ovh-a", "bare-b"},
		Tiers:                map[string]int{"ovh-a": 0, "bare-b": 1},
		FailureDomains:       map[string]FailureDomainOptions{"ovh-a": {Exit: "ovh"}, "bare-b": {Exit: ""}},
		RequiredExit:         "other-exit",
		AllowExitDegradation: &allowFalse,
	}, resolve); !errors.Is(err, ErrHotUpdateIneligible) {
		t.Fatalf("expected ErrHotUpdateIneligible when changing required_exit, got %v", err)
	}
}

func TestL1HotUpdatePreservesInferredPinAcrossOutage(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	allowDeg := false
	ovh := newFakeOutbound("ovh-a")
	bare := newFakeOutbound("bare-b")
	other := newFakeOutbound("other-exit")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{ovh, bare}, Options{
		Outbounds:            []string{"ovh-a", "bare-b"},
		Default:              "ovh-a",
		AllowExitDegradation: &allowDeg,
		Tiers:                map[string]int{"ovh-a": 0, "bare-b": 3},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-a":  {Exit: "ovh"},
			"bare-b": {Exit: ""},
		},
		Failover: FailoverOptions{FailureLimit: 1},
	})
	defer cleanup()
	g.mu.Lock()
	g.nowFn = func() time.Time { return now }
	la := g.leaves["ovh-a"]
	g.mu.Unlock()

	// Eject the last pinned leaf so selectedTCP becomes nil.
	g.recordEntryDialResult(la, N.NetworkTCP, 5*time.Millisecond, errors.New("ovh down"))
	g.mu.RLock()
	sel := g.selectedTagLocked(N.NetworkTCP)
	g.mu.RUnlock()
	if sel != "" {
		t.Fatalf("expected selectedTCP=nil during pinned outage, got %q", sel)
	}

	resolve := func(tag string) (adapter.Outbound, bool) {
		switch tag {
		case "ovh-a":
			return ovh, true
		case "bare-b":
			return bare, true
		case "other-exit":
			return other, true
		default:
			return nil, false
		}
	}

	// An L1 update attempting to drop ovh-a (leaving only bare-b or another exit) MUST fail preflight
	// because the inferred pin "ovh" is persisted independently of live selection.
	tx, err := g.PrepareUpdate(Options{
		Outbounds:            []string{"other-exit", "bare-b"},
		Default:              "other-exit",
		AllowExitDegradation: &allowDeg,
		Tiers:                map[string]int{"other-exit": 0, "bare-b": 3},
		FailureDomains: map[string]FailureDomainOptions{
			"other-exit": {Exit: "other"},
			"bare-b":     {Exit: ""},
		},
	}, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate: %v", err)
	}
	if err := tx.Commit(); err == nil {
		t.Fatalf("expected L1 commit removing inferred pinned exit during outage to be rejected")
	}
}
