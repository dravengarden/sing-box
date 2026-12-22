package tiersticky

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"
)

func newTierWakeGroup(t *testing.T, tiers, perTier int) (*Group, func()) {
	t.Helper()
	var outbounds []*fakeOutbound
	var tags []string
	tierOf := make(map[string]int)
	for tier := range tiers {
		for leaf := range perTier {
			tag := fmt.Sprintf("t%d-%d", tier, leaf)
			outbounds = append(outbounds, newFakeOutbound(tag, N.NetworkTCP, N.NetworkUDP))
			tags = append(tags, tag)
			tierOf[tag] = tier
		}
	}
	return buildTestGroup(t, outbounds, Options{
		Outbounds: tags,
		Tiers:     tierOf,
		Failover:  FailoverOptions{FailureLimit: 2},
		Probe: ProbeOptions{
			URL:       "https://example.test/204",
			Interval:  badoption.Duration(time.Hour),
			LazyTiers: true,
		},
	})
}

func failLeaf(g *Group, tag string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for range 2 {
		g.applyFailureLocked(g.leaves[tag], N.NetworkTCP, g.now(), "entry_dial_failure")
	}
}

// An uplink outage fails every leaf in every tier while clients keep dialing.
func TestTierWakeupStaysBoundedDuringUplinkOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const tiers, perTier, seconds = 12, 4, 120
		g, cleanup := newTierWakeGroup(t, tiers, perTier)
		defer cleanup()
		var probes atomic.Int64
		g.probeFn = func(context.Context, string, N.Dialer) (time.Duration, error) {
			probes.Add(1)
			time.Sleep(100 * time.Millisecond)
			return 0, errors.New("uplink down")
		}
		for range seconds * 10 {
			for tier := range tiers {
				for leaf := range perTier {
					failLeaf(g, fmt.Sprintf("t%d-%d", tier, leaf))
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		synctest.Wait()
		// Backoff admits at most a dozen rounds per tier over two minutes.
		if got, limit := probes.Load(), int64(12*tiers*perTier); got > limit {
			t.Fatalf("outage sent %d wake-up probes, want at most %d", got, limit)
		}
	})
}

func TestTierWakeupSkipsEjectedTierAndRecovers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, cleanup := newTierWakeGroup(t, 3, 2)
		defer cleanup()
		var mu sync.Mutex
		probed := make(map[string]int)
		g.probeFn = func(_ context.Context, _ string, d N.Dialer) (time.Duration, error) {
			mu.Lock()
			defer mu.Unlock()
			probed[d.(interface{ Tag() string }).Tag()]++
			return 40 * time.Millisecond, nil
		}
		g.mu.Lock()
		for _, tag := range []string{"t1-0", "t1-1"} {
			g.leaves[tag].tcp.ejectedUntil = g.now().Add(time.Minute)
		}
		g.mu.Unlock()
		failLeaf(g, "t0-0")
		failLeaf(g, "t0-1")
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if probed["t1-0"]+probed["t1-1"] != 0 || probed["t2-0"] != 1 || probed["t2-1"] != 1 {
			t.Fatalf("expected one round on tier 2 only, got %v", probed)
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if wake := g.tierWakes[tierWakeKey{N.NetworkTCP, 2}]; wake == nil || wake.inFlight || wake.interval != tierWakeMinInterval {
			t.Fatalf("successful round must clear in-flight state and backoff, got %+v", wake)
		}
	})
}

// With every tier ejected, a recovered fallback must come back before its
// ejection expires even while tier 0 stays down.
func TestTierWakeupRecoversWhenEveryTierIsEjected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, cleanup := newTierWakeGroup(t, 2, 1)
		defer cleanup()
		g.probeFn = func(_ context.Context, _ string, d N.Dialer) (time.Duration, error) {
			if d.(interface{ Tag() string }).Tag() == "t0-0" {
				return 0, errors.New("down")
			}
			return 40 * time.Millisecond, nil
		}
		g.mu.Lock()
		g.leaves["t1-0"].tcp.ejectedUntil = g.now().Add(10 * time.Minute)
		g.mu.Unlock()
		failLeaf(g, "t0-0")
		synctest.Wait()
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.isEjectedLocked(g.leaves["t1-0"], N.NetworkTCP, g.now()) {
			t.Fatal("recovered fallback tier stayed ejected")
		}
	})
}

func TestTierWakeupStateLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, cleanup := newTierWakeGroup(t, 2, 1)
		defer cleanup()
		var probes atomic.Int64
		release := make(chan struct{})
		g.probeFn = func(_ context.Context, _ string, d N.Dialer) (time.Duration, error) {
			if d.(interface{ Tag() string }).Tag() == "t1-0" {
				probes.Add(1)
				<-release
			}
			return 0, errors.New("down")
		}
		wake := func(network string) {
			g.mu.Lock()
			g.wakeNextTierLocked(0, network, g.now())
			g.mu.Unlock()
			synctest.Wait()
		}
		g.mu.Lock()
		g.leaves["t0-0"].tcp.ejectedUntil = g.now().Add(time.Hour)
		g.mu.Unlock()

		wake(N.NetworkTCP)
		g.mu.Lock()
		g.resetTierWakeBackoffLocked(time.Time{})
		g.mu.Unlock()
		wake(N.NetworkTCP)
		if got := probes.Load(); got != 1 {
			t.Fatalf("an interface change must keep the running round's guard, got %d rounds", got)
		}

		// A committed or rolled back update starts from clean state.
		g.mu.Lock()
		g.membershipRevision++
		g.mu.Unlock()
		wake(N.NetworkTCP)
		if got := probes.Load(); got != 2 {
			t.Fatalf("a round for retired members suppressed the new one, got %d rounds", got)
		}
		close(release)
		synctest.Wait()

		// Success shortens a long backoff to the minimum spacing.
		g.mu.Lock()
		state := g.tierWakes[tierWakeKey{N.NetworkTCP, 1}]
		state.nextAt = g.now().Add(tierWakeMaxInterval)
		g.resetTierWakeBackoffLocked(g.now())
		g.mu.Unlock()
		time.Sleep(tierWakeMinInterval)
		wake(N.NetworkTCP)
		if got := probes.Load(); got != 3 {
			t.Fatalf("success left the old backoff deadline in force, got %d rounds", got)
		}
	})
}

func TestTierWakeupKeepsTCPIndependentOfUDP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, cleanup := newTierWakeGroup(t, 2, 1)
		defer cleanup()
		var probes atomic.Int64
		g.probeFn = func(context.Context, string, N.Dialer) (time.Duration, error) {
			probes.Add(1)
			return 0, errors.New("down")
		}
		for _, network := range []string{N.NetworkUDP, N.NetworkTCP} {
			g.mu.Lock()
			g.healthPtr(g.leaves["t0-0"], network).ejectedUntil = g.now().Add(time.Hour)
			g.wakeNextTierLocked(0, network, g.now())
			g.mu.Unlock()
			synctest.Wait()
		}
		if got := probes.Load(); got != 2 {
			t.Fatalf("a UDP round suppressed the TCP one, got %d rounds", got)
		}
	})
}
