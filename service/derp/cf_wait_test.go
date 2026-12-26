//go:build with_gvisor

package derp

import (
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tailscale"
	"github.com/sagernet/sing/service"
)

type testDNS struct{ adapter.DNSTransportManager }

func (testDNS) Transport(string) (adapter.DNSTransport, bool) { return nil, true }

type testEndpoints struct {
	adapter.EndpointManager
	ep adapter.Endpoint
}

func (m testEndpoints) Get(string) (adapter.Endpoint, bool) { return m.ep, true }

func TestDERPWaitsForVerifier(t *testing.T) {
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), struct{ adapter.OutboundManager }{})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, testDNS{})
	logger := log.NewNOPFactory().Logger()
	ep, err := tailscale.NewEndpoint(ctx, nil, logger, "pending", option.TailscaleEndpointOptions{
		DialerOptions: option.DialerOptions{Detour: "test", AbstractDialerOptions: option.AbstractDialerOptions{DomainResolver: &option.DomainResolveOptions{Server: "test"}}},
		CFTailnet: &option.TailscaleCFTailnetOptions{
			Mode: "cf_primary", ControlURL: "https://control.example", CreateMachineKey: true,
			AuthorityPublicKeyHex: strings.Repeat("1", 64), OfflineRootPublicKeyHex: strings.Repeat("2", 64),
			MachineKeyPath: "seed", DeviceCertPath: "cert", MonotonicStorePath: "counter",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx = service.ContextWith[adapter.EndpointManager](ctx, testEndpoints{ep: ep})
	d := &Service{ctx: ctx, logger: logger, verifyClientEndpoint: []string{"pending"}, configPath: t.TempDir()}
	for _, stage := range adapter.ListStartStages {
		if err := d.Start(stage, nil); err != nil {
			t.Fatal(err)
		}
		if d.server != nil {
			t.Fatal("started before verifier was ready")
		}
	}
}
