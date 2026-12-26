//go:build with_gvisor

package tailscale

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/ipn/ipnlocal"
	"github.com/sagernet/tailscale/net/netcheck"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/wgengine/magicsock"
)

// HTTPS latency checks cannot distinguish two WebSocket regions sharing
// one authority. Use authenticated DERP connections in the current map.
type cfHome struct {
	standalone bool
	regions    []int
	current    atomic.Int32
	changed    time.Time // watch goroutine only
}

// A standalone two-region profile on one authority cannot distinguish
// a failed WebSocket by probing the shared HTTPS latency endpoint. Keep
// both approved receive paths warm, in profile order. Scoped deployments
// supply their own order and may include non-home regions.
func configuredHome(o *option.TailscaleCFTailnetOptions) *cfHome {
	if len(o.HomeDERPRegions) != 0 {
		return newCFHome(o.HomeDERPRegions)
	}
	if o.Mode != "cf_primary" || len(o.PeerDERPRegions) != 0 || len(o.CFDerpRegions) != 2 {
		return nil
	}
	a, b := o.CFDerpRegions[0], o.CFDerpRegions[1]
	u, err := url.Parse(a.WSURL)
	if err != nil || u.Host == "" || (u.Scheme != "ws" && u.Scheme != "wss") {
		return nil
	}
	v, err := url.Parse(b.WSURL)
	if err != nil || v.Scheme != u.Scheme || !strings.EqualFold(v.Host, u.Host) || a.RegionID == b.RegionID || a.RegionID > 65535 || b.RegionID > 65535 {
		return nil
	}
	h := newCFHome([]int{a.RegionID, b.RegionID})
	h.standalone = true
	return h
}

func newCFHome(ids []int) *cfHome {
	if len(ids) == 0 {
		return nil
	}
	h := &cfHome{regions: slices.Clone(ids)}
	h.current.Store(int32(ids[0]))
	return h
}

// Mobile reloads may start a second box before draining the first.
// Protect the hook pair together and restore the previous live scope if
// startup fails. Never replace an embedding application's transport policy.
var standaloneHomes []*cfHome // guarded by peerRegionLock

func setStandaloneHome() {
	if len(standaloneHomes) == 0 {
		magicsock.HookHomeDERPRegion.Store(nil)
		magicsock.HookFallbackDERPRegions.Store(nil)
		return
	}
	h := standaloneHomes[len(standaloneHomes)-1]
	magicsock.HookFallbackDERPRegions.Store(func() []int { return h.regions })
	magicsock.HookHomeDERPRegion.Store(func() int { return int(h.current.Load()) })
}

func (h *cfHome) uninstallStandalone() error {
	peerRegionLock.Lock()
	defer peerRegionLock.Unlock()
	if i := slices.Index(standaloneHomes, h); i >= 0 {
		standaloneHomes = slices.Delete(standaloneHomes, i, i+1)
		setStandaloneHome()
	}
	return nil
}

func (h *cfHome) install(scope *adapter.Scope) (bool, error) {
	peerRegionLock.Lock()
	defer peerRegionLock.Unlock()
	if h.standalone {
		if magicsock.HookPeerTransportPolicy.Load() != nil || (len(standaloneHomes) == 0 && (magicsock.HookHomeDERPRegion.Load() != nil || magicsock.HookFallbackDERPRegions.Load() != nil)) {
			return false, nil
		}
		standaloneHomes = append(standaloneHomes, h)
		setStandaloneHome()
		scope.Add(h.uninstallStandalone)
		return true, nil
	}
	if magicsock.HookHomeDERPRegion.Load() != nil {
		return false, errors.New("home policy already in use")
	}
	magicsock.HookHomeDERPRegion.Store(func() int { return int(h.current.Load()) })
	scope.Add(func() error { magicsock.HookHomeDERPRegion.Store(nil); return nil })
	return true, nil
}

// A removed region is never a valid home, even during hysteresis. Keep
// the current mapped home through brief reconnects and total outages.
func (h *cfHome) update(now time.Time, dm *tailcfg.DERPMap, connected func(int) bool) bool {
	current := int(h.current.Load())
	valid := dm != nil && dm.Regions[current] != nil
	next := 0
	if valid {
		next = current
	}
	for _, id := range h.regions {
		if dm == nil || dm.Regions[id] == nil {
			continue
		}
		if connected(id) {
			next = id
			break
		}
		if next == 0 {
			next = id
		}
	}
	if next == current {
		h.changed = time.Time{}
		return false
	}
	if valid {
		if h.changed.IsZero() {
			h.changed = now
		}
		if now.Sub(h.changed) < netcheck.PreferredDERPFrameTime/2 {
			return false
		}
	}
	h.changed = time.Time{}
	h.current.Store(int32(next))
	return true
}

func (h *cfHome) watch(scope *adapter.Scope, backend *ipnlocal.LocalBackend) {
	stop := make(chan struct{})
	done := make(chan struct{})
	scope.Add(func() error { close(stop); <-done; return nil })
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-ticker.C:
				if h.update(now, backend.DERPMap(), backend.HealthTracker().DERPRegionConnected) {
					backend.MagicConn().ReSTUN("scoped-home-change")
				}
			}
		}
	}()
}
