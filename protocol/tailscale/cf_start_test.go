//go:build with_gvisor

package tailscale

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/net/tsaddr"
	"github.com/sagernet/tailscale/tsnet"
)

type cfStartNetwork struct{ adapter.NetworkManager }

func (cfStartNetwork) InterfaceMonitor() tun.DefaultInterfaceMonitor { return nil }
func (cfStartNetwork) AutoDetectInterfaceFunc() control.Func         { return nil }
func (cfStartNetwork) AutoRedirectOutputMark() uint32                { return 0 }

type startupClock struct {
	now          time.Time
	reads        int
	correctAfter int
}

func (c *startupClock) TimeFunc() func() time.Time {
	return func() time.Time {
		c.reads++
		if c.reads == c.correctAfter {
			c.now = c.now.Add(24 * time.Hour)
		}
		return c.now
	}
}

// The outbound manager starts endpoints during pre-start, before NTP.
// The endpoint manager's own Start stage runs after NTP and before DERP.
func TestCFEnrollmentAfterNTP(t *testing.T) {
	for _, late := range []bool{false, true} {
		name := "initial-sync"
		if late {
			name = "late-correction"
		}
		t.Run(name, func(t *testing.T) {
			o, signer := mobileOptions(t)
			o.MagicDNSSuffix = "mesh.example"
			state := filepath.Dir(o.MachineKeyPath)
			r, err := newCFTailnetRuntime(o)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(1800000000, 0)
			clock := &startupClock{now: now.Add(-24 * time.Hour)}
			ctx := service.ContextWith[ntp.TimeService](context.Background(), clock)
			logger := &enrollmentLog{ContextLogger: log.NewNOPFactory().Logger()}
			ep := &Endpoint{Adapter: endpoint.NewAdapter("tailscale", "mobile", nil, nil), ctx: ctx, network: cfStartNetwork{}, cfTailnet: r, logger: logger, server: &tsnet.Server{Dir: state}, taildrop: &taildropManager{directory: state}}
			registry := endpoint.NewRegistry()
			endpoint.Register(registry, "tailscale", func(context.Context, adapter.Router, log.ContextLogger, string, option.TailscaleEndpointOptions) (adapter.Endpoint, error) {
				return ep, nil
			})
			manager := endpoint.NewManager(registry)
			if err := manager.Create(ctx, nil, logger, "mobile", "tailscale", nil); err != nil {
				t.Fatal(err)
			}
			out := outbound.NewManager(nil, manager, "mobile")
			if err := out.Initialize(nil); err != nil {
				t.Fatal(err)
			}
			scope := adapter.NewScope(ctx, logger)
			defer scope.Close()
			if err := manager.Start(adapter.StartStateInitialize, scope); err != nil {
				t.Fatal(err)
			}
			pub, err := os.ReadFile(o.MachineKeyPath + ".public")
			if err != nil {
				t.Fatal("seed not created in Initialize", err)
			}
			env, err := controlws.SignEnvelope(controlws.DeviceCert{
				Version: 1, StableID: "client", Generation: 1, AuthEpoch: 1, MachineKeyHex: string(pub),
				IssuedAtMs: uint64(now.UnixMilli()), ExpiresAtMs: uint64(now.Add(time.Hour).UnixMilli()),
			}, controlws.DomainDeviceCert, "auth", signer)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(o.DeviceCertPath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := out.Start(adapter.StartStateStart, scope); err != nil {
				t.Fatal(err)
			}
			if !ep.AwaitingCertificate() || r.edge != nil || clock.reads != 0 {
				t.Error("identity evaluated before NTP")
			}
			if !ep.PreferredDomain(nil, "node.mesh.example") || !ep.PreferredAddress(nil, tsaddr.TailscaleServiceIP()) {
				t.Fatal("overlay escaped while awaiting time")
			}
			if _, err := ep.DialContext(ctx, "udp", M.ParseSocksaddr("clock.mesh.example:123")); err == nil || !strings.Contains(err.Error(), "not ready") {
				t.Fatal("NTP detour should fail immediately", err)
			}
			if late {
				clock.correctAfter = 2
			} else {
				clock.now = now
			}
			if err := manager.Start(adapter.StartStateStart, scope); err != nil {
				t.Fatal(err)
			}
			if ep.AwaitingCertificate() || ep.server.ControlClientGetter == nil || r.edge == nil {
				t.Fatal("identity unavailable when DERP starts")
			}
			if !ep.PreferredDomain(nil, "node.mesh.example") || !ep.PreferredAddress(nil, tsaddr.TailscaleServiceIP()) {
				t.Fatal("overlay escaped before tsnet startup")
			}
			if clock.reads != 1 && !late || clock.reads != 2 && late {
				t.Fatalf("unexpected clock reads: %d", clock.reads)
			}
		})
	}
}
