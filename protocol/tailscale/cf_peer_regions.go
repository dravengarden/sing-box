//go:build with_gvisor

package tailscale

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/wgengine/magicsock"
)

func validatePeerRegions(o *option.TailscaleCFTailnetOptions, configured map[int]string) error {
	peers := o.PeerDERPRegions
	if len(peers) == 0 {
		peers = o.ManagedPeerDERPRegions
	}
	covered := make(map[int]bool)
	for _, regions := range peers {
		for _, id := range regions {
			covered[id] = true
		}
	}
	if len(o.HomeDERPRegions) > 0 {
		seen := map[int]bool{}
		for _, id := range o.HomeDERPRegions {
			if o.Mode != "cf_primary" || configured[id] == "" || id > 65535 || seen[id] || !covered[id] {
				return errors.New("invalid cf_tailnet.home_derp_regions")
			}
			seen[id] = true
		}
	}
	for id, regions := range o.PeerDERPRegions {
		if o.Mode != "cf_primary" || id == "" || strings.TrimSpace(id) != id || len(regions) == 0 {
			return errors.New("cf_tailnet.peer_derp_regions requires cf_primary, stable IDs and nonempty region lists")
		}
		seen := make(map[int]bool)
		for _, region := range regions {
			if configured[region] == "" || region > 65535 || seen[region] {
				return fmt.Errorf("cf_tailnet.peer_derp_regions: unknown or duplicate region %d", region)
			}
			seen[region] = true
		}
	}
	return nil
}

var peerRegionLock sync.Mutex

// Install only for the lifetime of a running standalone endpoint. An embedding
// application may already own this process-wide hook.
func (r *cfTailnetRuntime) installPeerRegions(scope *adapter.Scope) error {
	if r == nil || len(r.peerRegions) == 0 {
		return nil
	}
	peerRegionLock.Lock()
	defer peerRegionLock.Unlock()
	if magicsock.HookPeerTransportPolicy.Load() != nil {
		return errors.New("peer transport policy already in use")
	}
	magicsock.HookPeerTransportPolicy.Store(func(id tailcfg.StableNodeID) magicsock.PeerTransportPolicy {
		regions := r.peerRegions[string(id)]
		return magicsock.PeerTransportPolicy{NativeUDP: len(regions) > 0, DERPRegions: regions}
	})
	scope.Add(func() error {
		peerRegionLock.Lock()
		defer peerRegionLock.Unlock()
		magicsock.HookPeerTransportPolicy.Store(nil)
		return nil
	})
	return nil
}
