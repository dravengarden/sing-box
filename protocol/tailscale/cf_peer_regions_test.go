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
		if err = r.home.install(s); err != nil {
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
