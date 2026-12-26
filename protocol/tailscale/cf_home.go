//go:build with_gvisor

package tailscale

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/tailscale/ipn/ipnlocal"
	"github.com/sagernet/tailscale/net/netcheck"
	"github.com/sagernet/tailscale/wgengine/magicsock"
)

// HTTPS latency checks cannot distinguish two WebSocket regions sharing
// one authority. Compare each new dial with authenticated DERP activity.
// Only scoped endpoints with warm connections to both regions opt in.
type cfHome struct {
	regions []int
	current atomic.Int32
	mu      sync.Mutex
	dials   map[int]time.Time
}

func newCFHome(ids []int) *cfHome {
	if len(ids) == 0 {
		return nil
	}
	h := &cfHome{regions: slices.Clone(ids), dials: map[int]time.Time{}}
	h.current.Store(int32(ids[0]))
	return h
}

func (h *cfHome) dial(id int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dials[id] = time.Now()
}

func (h *cfHome) install(scope *adapter.Scope) error {
	peerRegionLock.Lock()
	defer peerRegionLock.Unlock()
	if magicsock.HookHomeDERPRegion.Load() != nil {
		return errors.New("home policy already in use")
	}
	magicsock.HookHomeDERPRegion.Store(func() int { return int(h.current.Load()) })
	scope.Add(func() error { magicsock.HookHomeDERPRegion.Store(nil); return nil })
	return nil
}

func (h *cfHome) pick(last func(int) time.Time) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, id := range h.regions {
		if frame := last(id); !frame.IsZero() && !frame.Before(h.dials[id]) {
			return id
		}
	}
	return int(h.current.Load())
}

func (h *cfHome) watch(scope *adapter.Scope, backend *ipnlocal.LocalBackend) {
	stop := make(chan struct{})
	done := make(chan struct{})
	scope.Add(func() error { close(stop); <-done; return nil })
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		var changed time.Time
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				next := h.pick(backend.HealthTracker().GetDERPRegionReceivedTime)
				if next == int(h.current.Load()) {
					changed = time.Time{}
					continue
				}
				if changed.IsZero() {
					changed = time.Now()
					continue
				}
				if time.Since(changed) < netcheck.PreferredDERPFrameTime/2 {
					continue
				}
				h.current.Store(int32(next))
				backend.MagicConn().ReSTUN("scoped-home-change")
				changed = time.Time{}
			}
		}
	}()
}
