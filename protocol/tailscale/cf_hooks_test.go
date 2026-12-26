//go:build with_gvisor

package tailscale

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/tsnet"
)

type cfTestDNS struct{ adapter.DNSTransportManager }

func (cfTestDNS) Transport(string) (adapter.DNSTransport, bool) { return nil, true }

func TestCFSingleOwnerPerConfiguration(t *testing.T) {
	registry := endpoint.NewRegistry()
	RegisterEndpoint(registry)
	manager := endpoint.NewManager(registry)
	ctx := service.ContextWith[adapter.EndpointManager](context.Background(), manager)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, struct{ adapter.OutboundManager }{})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, cfTestDNS{})
	add := func(tag, mode string) error {
		o := option.TailscaleEndpointOptions{}
		o.Detour = "test"
		o.DomainResolver = &option.DomainResolveOptions{Server: "test"}
		if mode != "" {
			o.CFTailnet = &option.TailscaleCFTailnetOptions{Mode: mode}
		}
		return manager.Create(ctx, nil, log.NewNOPFactory().Logger(), tag, "tailscale", &o)
	}
	for _, mode := range []string{"cf_primary", "", "legacy_only", "cf_shadow"} {
		if err := add("ep-"+mode, mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []string{"cf_primary", "cf_canary_guarded"} {
		if err := add("second-"+mode, mode); err == nil || !strings.Contains(err.Error(), "only one active cf_tailnet") {
			t.Fatalf("second %s: %v", mode, err)
		}
	}
}

func TestCFHookReload(t *testing.T) {
	begin := func(name string, fail bool) *adapter.Scope {
		t.Helper()
		dir := t.TempDir()
		if fail {
			dir = filepath.Join(dir, "file")
			if err := os.WriteFile(dir, nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		r, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
			Mode: "cf_primary", CFDerpRegions: []option.TailscaleCFDerpRegion{{RegionID: 1, WSURL: "wss://" + name + ".example"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		logger := log.NewNOPFactory().Logger()
		ep := &Endpoint{ctx: ctx, logger: logger, cfTailnet: r, server: &tsnet.Server{Dir: dir}, taildrop: &taildropManager{directory: dir}}
		scope := adapter.NewScope(ctx, logger)
		t.Cleanup(func() { scope.Close() })
		if err := ep.Start(adapter.StartStateInitialize, scope); (err != nil) != fail {
			t.Fatalf("initialize %s: %v", name, err)
		}
		return scope
	}
	check := func(name string) {
		t.Helper()
		url, ok := derphttp.HookWebSocketRegionPolicy.Get()(1, nil, "")
		if !ok || url != "wss://"+name+".example" {
			t.Fatalf("expected %s owner, got %q", name, url)
		}
	}
	old := begin("old", false)
	begin("failed", true).Close()
	check("old")
	next := begin("next", false)
	check("next")
	next.Close()
	check("old")
	next = begin("new", false)
	old.Close()
	check("new")
	next.Close()
	if activeCFTailnet.Load() != nil {
		t.Fatal("owner leaked")
	}
}

func TestCFMultiEndpointPolicies(t *testing.T) {
	for _, first := range []bool{true, false} {
		for _, explicit := range []bool{true, false} {
			registry := endpoint.NewRegistry()
			RegisterEndpoint(registry)
			manager := endpoint.NewManager(registry)
			ctx := service.ContextWith[adapter.EndpointManager](t.Context(), manager)
			ctx = service.ContextWith[adapter.OutboundManager](ctx, struct{ adapter.OutboundManager }{})
			ctx = service.ContextWith[adapter.DNSTransportManager](ctx, cfTestDNS{})
			add := func(tag string, cf bool) error {
				o := option.TailscaleEndpointOptions{}
				o.Detour = "test"
				o.DomainResolver = &option.DomainResolveOptions{Server: "test"}
				if cf {
					o.CFTailnet = &option.TailscaleCFTailnetOptions{Mode: "cf_primary", CFDerpRegions: []option.TailscaleCFDerpRegion{{RegionID: 1, WSURL: "wss://example.org/a"}, {RegionID: 2, WSURL: "wss://example.org/b"}}}
					if explicit {
						o.CFTailnet.PeerDERPRegions = map[string][]int{"a": {1, 2}}
					}
				}
				return manager.Create(ctx, nil, log.NewNOPFactory().Logger(), tag, "tailscale", &o)
			}
			if err := add("first", first); err != nil {
				t.Fatal(err)
			}
			err := add("second", !first)
			if (err != nil) != explicit || err != nil && !strings.Contains(err.Error(), "single Tailscale endpoint") {
				t.Fatalf("first=%v explicit=%v: %v", first, explicit, err)
			}
			if !explicit {
				for _, ep := range manager.Endpoints() {
					if r := ep.(*Endpoint).cfTailnet; r != nil && r.home != nil {
						t.Fatal("implicit policy active")
					}
				}
			}
		}
	}
}
