//go:build with_gvisor

package tailscale

import (
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/wgengine/magicsock"
)

func TestPeerRegions(t *testing.T) {
	o := &option.TailscaleCFTailnetOptions{Mode: "cf_primary", CFDerpRegions: []option.TailscaleCFDerpRegion{{RegionID: 1, WSURL: "wss://example.org/a"}}}
	scope := adapter.NewScope(t.Context(), nil)
	defer scope.Close()
	for _, ids := range [][]int{nil, {1, 1}, {2}} {
		o.PeerDERPRegions = map[string][]int{"a": ids}
		if _, err := newCFTailnetRuntime(o); err == nil {
			t.Fatal("accepted invalid policy", ids)
		}
	}
	o.PeerDERPRegions = map[string][]int{"a": {1}}
	r, err := newCFTailnetRuntime(o)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.installPeerRegions(scope); err != nil {
		t.Fatal(err)
	}
	if err = r.installPeerRegions(scope); err == nil {
		t.Fatal("replaced active policy")
	}
	policy := magicsock.HookPeerTransportPolicy.Load()
	if p := policy("a"); !p.NativeUDP || !slices.Equal(p.DERPRegions, []int{1}) {
		t.Fatal(p)
	}
	if p := policy("unknown"); p.NativeUDP || len(p.DERPRegions) != 0 {
		t.Fatal(p)
	}
	if err = scope.Close(); err != nil || magicsock.HookPeerTransportPolicy.Load() != nil {
		t.Fatal("leaked policy")
	}
}

func TestHomeUsesWebSocketActivity(t *testing.T) {
	h := newCFHome([]int{1, 2})
	activity := map[int]time.Time{}
	last := func(id int) time.Time { return activity[id] }
	h.dial(1)
	h.dial(2)
	activity[2] = time.Now()
	if h.pick(last) != 2 {
		t.Fatal("unavailable first region")
	}
	activity[1] = time.Now()
	if h.pick(last) != 1 {
		t.Fatal("primary did not recover")
	}
	h.dial(1)
	if h.pick(last) != 2 {
		t.Fatal("stale frame masked reconnect")
	}
}
