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
func (s *stubOutboundMgr) Default() adapter.Outbound                                                                   { return nil }
func (s *stubOutboundMgr) Remove(tag string) error                                                                     { return nil }
func (s *stubOutboundMgr) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error        { return nil }
func (s *stubOutboundMgr) Tag(adapter.Outbound) (string, bool)                                                         { return "", false }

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

	// Seed EWMA on leaf-b to verify preservation across hot update.
	g.mu.Lock()
	g.leaves["leaf-b"].tcp.ewmaMillis = 77.5
	g.leaves["leaf-b"].tcp.hasSample = true
	g.sticky["example.com"] = stickyEntry{tag: "leaf-a", expiresAt: time.Now().Add(time.Minute)}
	g.mu.Unlock()

	// Telemetry dir change must fail closed.
	bad := initial
	bad.Telemetry.Dir = "other-dir"
	if _, err := g.PrepareUpdate(bad, mgr.Outbound); !errors.Is(err, ErrHotUpdateIneligible) {
		t.Fatalf("expected ErrHotUpdateIneligible, got %v", err)
	}

	// Concurrent selection & probes while updating members (remove leaf-a, add leaf-c) + tuning spill=4.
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
					_ = g.Snapshot()
					_ = g.All()
				}
			}
		}()
	}

	updated := initial
	updated.Outbounds = []string{"leaf-b", "leaf-c"}
	updated.Default = "leaf-b"
	updated.Tiers = map[string]int{"leaf-b": 0, "leaf-c": 1}
	updated.StickySpillConcurrency = 4

	tx, err := g.PrepareUpdate(updated, mgr.Outbound)
	if err != nil {
		t.Fatalf("PrepareUpdate: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Verify members, preserved EWMA on leaf-b, pruned sticky entry for leaf-a, and spill=4.
	if !slices.Equal(g.All(), []string{"leaf-b", "leaf-c"}) {
		t.Fatalf("All() = %v, want [leaf-b leaf-c]", g.All())
	}
	g.mu.RLock()
	ewmaB := g.leaves["leaf-b"].tcp.ewmaMillis
	spill := g.stickySpillConcurrency
	_, staleSticky := g.sticky["example.com"]
	g.mu.RUnlock()
	if ewmaB != 77.5 || spill != 4 || staleSticky {
		t.Fatalf("post-commit state mismatch: ewmaB=%v spill=%d staleSticky=%v", ewmaB, spill, staleSticky)
	}

	// Rollback must restore leaf-a/leaf-b, spill=1, and sticky map.
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	close(stop)
	wg.Wait()

	if !slices.Equal(g.All(), []string{"leaf-a", "leaf-b"}) {
		t.Fatalf("All() after rollback = %v, want [leaf-a leaf-b]", g.All())
	}
	g.mu.RLock()
	spillAfter := g.stickySpillConcurrency
	_, restoredSticky := g.sticky["example.com"]
	g.mu.RUnlock()
	if spillAfter != 1 || !restoredSticky {
		t.Fatalf("post-rollback state mismatch: spill=%d restoredSticky=%v", spillAfter, restoredSticky)
	}
}
