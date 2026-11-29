package tiersticky

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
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
	g.probeFn = func(_ context.Context, _ string, _ N.Dialer) (time.Duration, error) {
		return 25 * time.Millisecond, nil
	}
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	if !slices.Equal(g.Dependencies(), []string{"leaf-a", "leaf-b"}) {
		t.Fatalf("initial Dependencies() = %v, want [leaf-a leaf-b]", g.Dependencies())
	}

	// Seed EWMA on leaf-b and a sticky entry on a dedicated host never dialed by concurrent workers.
	g.mu.Lock()
	g.leaves["leaf-b"].tcp.ewmaMillis = 77.5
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
	ewmaB := g.leaves["leaf-b"].tcp.ewmaMillis
	spill := g.stickySpillConcurrency
	_, staleSticky := g.sticky["removed-leaf-only.example"]
	g.mu.RUnlock()
	if ewmaB != 77.5 || spill != 4 || staleSticky {
		t.Fatalf("post-commit state mismatch: ewmaB=%v spill=%d staleSticky=%v", ewmaB, spill, staleSticky)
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
	oldB.tcp.confirmPending = true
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
	g.applyProbeResult(retiredA, 10*time.Millisecond, nil)
	g.mu.RLock()
	frozen := g.commonModeFrozen
	newConfirmPending := g.leaves["leaf-b"].tcp.confirmPending
	g.mu.RUnlock()
	if !frozen {
		t.Fatal("retired probe cleared live commonModeFrozen")
	}
	if newConfirmPending {
		t.Fatal("cloned leafState kept stale confirmPending=true")
	}
}
