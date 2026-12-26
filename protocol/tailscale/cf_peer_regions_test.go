//go:build with_gvisor

package tailscale

import (
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/health"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/util/eventbus"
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

func TestHomeReconnectAndMapChange(t *testing.T) {
	bus := eventbus.New()
	defer bus.Close()
	tr := health.NewTracker(bus)
	h := newCFHome([]int{1, 2})
	dm := &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{1: {}, 2: {}}}
	now := time.Now()
	check := func(seconds int, want int32, changed bool) {
		t.Helper()
		if h.update(now.Add(time.Duration(seconds)*time.Second), dm, tr.DERPRegionConnected) != changed || h.current.Load() != want {
			t.Fatalf("second %d: got %d, want %d", seconds, h.current.Load(), want)
		}
	}
	tr.SetDERPRegionConnectedState(1, true)
	tr.SetDERPRegionConnectedState(2, true)
	tr.NoteDERPRegionReceivedFrame(1)
	check(0, 1, false)
	tr.SetDERPRegionConnectedState(1, false)
	check(1, 1, false)
	tr.SetDERPRegionConnectedState(1, true) // no new frame timestamp
	check(2, 1, false)
	check(7, 1, false)
	delete(dm.Regions, 1)
	check(8, 2, true)
	dm.Regions[1] = &tailcfg.DERPRegion{}
	check(9, 2, false)
	check(13, 1, true)
	tr.SetDERPRegionConnectedState(1, false)
	check(14, 1, false)
	check(18, 2, true)
}

func TestHomeCoverageAndOwner(t *testing.T) {
	o := &option.TailscaleCFTailnetOptions{Mode: "cf_primary", CFDerpRegions: []option.TailscaleCFDerpRegion{{RegionID: 1, WSURL: "wss://example.org/a"}, {RegionID: 2, WSURL: "wss://example.org/b"}}}
	scope := adapter.NewScope(t.Context(), nil)
	magicsock.HookHomeDERPRegion.Store(func() int { return 3 })
	defer magicsock.HookHomeDERPRegion.Store(nil)
	defer scope.Close()
	if installed, err := configuredHome(o).install(scope); err != nil || installed || magicsock.HookHomeDERPRegion.Load()() != 3 || magicsock.HookFallbackDERPRegions.Load() != nil {
		t.Fatal("implicit policy interfered with existing owner")
	}
	o.HomeDERPRegions = []int{1, 2}
	o.PeerDERPRegions = map[string][]int{"a": {1}}
	if _, err := newCFTailnetRuntime(o); err == nil {
		t.Fatal("uncovered home accepted")
	}
	o.PeerDERPRegions["b"] = []int{2}
	r, err := newCFTailnetRuntime(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.home.install(scope); err == nil {
		t.Fatal("explicit policy ignored owner")
	}
}

func TestStandaloneSharedAuthority(t *testing.T) {
	opts := &option.TailscaleCFTailnetOptions{Mode: "cf_primary", CFDerpRegions: []option.TailscaleCFDerpRegion{
		{RegionID: 1, WSURL: "wss://example.org/one"},
		{RegionID: 2, WSURL: "wss://example.org/two"},
	}}
	install := func() *adapter.Scope {
		r, err := newCFTailnetRuntime(opts)
		if err != nil || r.home == nil {
			t.Fatalf("missing home %v", err)
		}
		s := adapter.NewScope(t.Context(), nil)
		if installed, err := r.home.install(s); err != nil || !installed {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	check := func(ids ...int) {
		t.Helper()
		if magicsock.HookPeerTransportPolicy.Load() != nil || magicsock.HookHomeDERPRegion.Load()() != ids[0] || !slices.Equal(magicsock.HookFallbackDERPRegions.Load()(), ids) {
			t.Fatal("incorrect standalone policy")
		}
	}
	first := install()
	check(1, 2)
	slices.Reverse(opts.CFDerpRegions)
	second := install()
	check(2, 1)
	second.Close()
	check(1, 2)
	first.Close()
	if magicsock.HookHomeDERPRegion.Load() != nil || magicsock.HookFallbackDERPRegions.Load() != nil {
		t.Fatal("leaked hooks")
	}
	opts.CFDerpRegions[0].WSURL = "wss://other.example.org/two"
	if configuredHome(opts) != nil {
		t.Fatal("overrode independent probes")
	}
}
