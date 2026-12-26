//go:build with_gvisor

package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/tailscale/net/tsaddr"

	mDNS "github.com/miekg/dns"
)

func TestCFPendingRoutes(t *testing.T) {
	o, _ := mobileOptions(t)
	if err := json.Unmarshal([]byte(`{"magic_dns_suffix":"mesh.example."}`), o); err != nil {
		t.Fatal(err)
	}
	r, err := newCFTailnetRuntime(o)
	if err != nil {
		t.Fatal(err)
	}
	ep := &Endpoint{cfTailnet: r, logger: log.NewNOPFactory().Logger()}
	for _, addr := range []netip.Addr{tsaddr.CGNATRange().Addr().Next(), tsaddr.TailscaleServiceIP(), tsaddr.TailscaleServiceIPv6()} {
		if !ep.PreferredAddress(nil, addr) {
			t.Errorf("lost overlay route for %v", addr)
		}
	}
	if ep.PreferredAddress(nil, netip.MustParseAddr("192.0.2.1")) {
		t.Error("claimed unrelated address")
	}
	dns := &DNSTransport{endpoint: ep}
	for _, domain := range []string{"mesh.example", "Node.MESH.example."} {
		if !ep.PreferredDomain(nil, domain) || !dns.PreferredDomain(domain) {
			t.Errorf("lost route for %s", domain)
		}
	}
	if ep.PreferredDomain(nil, "othermesh.example") || dns.PreferredDomain("othermesh.example") {
		t.Error("claimed unrelated name")
	}
	if t.Failed() {
		return
	}
	ctx := context.Background()
	dst := M.ParseSocksaddr("node.mesh.example:443")
	if _, err := ep.DialContext(ctx, "tcp", dst); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatal(err)
	}
	if _, err := ep.ListenPacket(ctx, dst); err == nil || !strings.Contains(err.Error(), "not ready") {
		t.Fatal(err)
	}
	if _, err := dns.Exchange(ctx, new(mDNS.Msg).SetQuestion("node.mesh.example.", mDNS.TypeA)); !errors.Is(err, errCFPending) {
		t.Fatal(err)
	}
}

func TestCFPendingCustomPrefixes(t *testing.T) {
	o, _ := mobileOptions(t)
	if err := json.Unmarshal([]byte(`{"overlay_prefixes":["192.0.2.0/24","2001:db8::/48"]}`), o); err != nil {
		t.Fatal(err)
	}
	r, err := newCFTailnetRuntime(o)
	if err != nil {
		t.Fatal(err)
	}
	ep := &Endpoint{cfTailnet: r}
	for _, ip := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8::1"} {
		if !ep.PreferredAddress(nil, netip.MustParseAddr(ip)) {
			t.Errorf("lost route for %s", ip)
		}
	}
	if ep.PreferredAddress(nil, tsaddr.CGNATRange().Addr().Next()) || ep.PreferredDomain(nil, "other.example") {
		t.Fatal("claimed unrelated destination")
	}
}
