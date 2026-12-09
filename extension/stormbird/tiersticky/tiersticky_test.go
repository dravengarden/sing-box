package tiersticky

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/extension/stormbird/tcpinfo"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

type fakeOutbound struct {
	tag       string
	networks  []string
	dialDelay time.Duration
	dialErr   atomic.Pointer[error]
	dialCount atomic.Int32
	udpErr    atomic.Pointer[error]
}

func newFakeOutbound(tag string, networks ...string) *fakeOutbound {
	if len(networks) == 0 {
		networks = []string{N.NetworkTCP, N.NetworkUDP}
	}
	return &fakeOutbound{tag: tag, networks: networks}
}

func (f *fakeOutbound) Type() string           { return "fake" }
func (f *fakeOutbound) Tag() string            { return f.tag }
func (f *fakeOutbound) Network() []string      { return f.networks }
func (f *fakeOutbound) Dependencies() []string { return nil }
func (f *fakeOutbound) setErr(err error) {
	if err == nil {
		f.dialErr.Store(nil)
		return
	}
	f.dialErr.Store(&err)
}
func (f *fakeOutbound) setUDPErr(err error) {
	if err == nil {
		f.udpErr.Store(nil)
		return
	}
	f.udpErr.Store(&err)
}

func (f *fakeOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	f.dialCount.Add(1)
	if f.dialDelay > 0 {
		select {
		case <-time.After(f.dialDelay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if ep := f.dialErr.Load(); ep != nil {
		return nil, *ep
	}
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		buf := make([]byte, 256)
		for {
			n, err := c2.Read(buf)
			if n > 0 {
				_, _ = c2.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	return c1, nil
}

func (f *fakeOutbound) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	if ep := f.udpErr.Load(); ep != nil {
		return nil, *ep
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

type fakeOutboundManager struct {
	outbounds map[string]adapter.Outbound
}

func (m *fakeOutboundManager) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (m *fakeOutboundManager) Outbounds() []adapter.Outbound {
	out := make([]adapter.Outbound, 0, len(m.outbounds))
	for _, o := range m.outbounds {
		out = append(out, o)
	}
	return out
}
func (m *fakeOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	o, ok := m.outbounds[tag]
	return o, ok
}
func (m *fakeOutboundManager) Default() adapter.Outbound { return nil }
func (m *fakeOutboundManager) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return nil
}

func buildTestGroup(t *testing.T, members []*fakeOutbound, opts Options) (*Group, func()) {
	t.Helper()
	mgr := &fakeOutboundManager{outbounds: make(map[string]adapter.Outbound, len(members))}
	for _, m := range members {
		mgr.outbounds[m.tag] = m
	}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "proxy", opts)
	if err != nil {
		t.Fatalf("New tier_sticky: %v", err)
	}
	g := raw.(*Group)
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("StartStateStart: %v", err)
	}
	if err := g.Start(adapter.StartStateStarted, scope); err != nil {
		t.Fatalf("StartStateStarted: %v", err)
	}
	return g, func() { _ = g.Close() }
}

// 1. Single dead destination x 50 concurrent failures -> 0 leaf ejections!
func TestSingleBadDestinationNeverEjectsLeaf(t *testing.T) {
	a := newFakeOutbound("ovh-s3-a")
	b := newFakeOutbound("ovh-s3-b")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds: []string{"ovh-s3-a", "ovh-s3-b"},
		Failover:  FailoverOptions{FailureLimit: 2, PassiveConfirmHosts: 2},
	})
	defer cleanup()

	var probeCalls atomic.Int32
	g.probeFn = func(_ context.Context, _ string, _ N.Dialer) (time.Duration, error) {
		probeCalls.Add(1)
		return 180 * time.Millisecond, nil
	}

	g.mu.RLock()
	leafA := g.leaves["ovh-s3-a"]
	g.mu.RUnlock()

	for i := 0; i < 50; i++ {
		g.recordPostWriteError(leafA, N.NetworkTCP, "dead-site.example", errors.New("connection reset"))
	}
	snap := g.Snapshot()
	if snap.SelectedTCP != "ovh-s3-a" {
		t.Fatalf("single bad destination switched active leaf to %s", snap.SelectedTCP)
	}
	if snap.Leaves[0].EjectedUntil != nil {
		t.Fatalf("single bad destination ejected healthy leaf")
	}
	if probeCalls.Load() != 0 {
		t.Fatalf("single bad destination should not trigger multi-host confirmation probe, got %d", probeCalls.Load())
	}

	// Second distinct host triggers immediate confirmation probe (and healthy probe keeps leaf).
	g.recordPostWriteError(leafA, N.NetworkTCP, "other-site.example", errors.New("connection reset"))
	time.Sleep(50 * time.Millisecond)
	if probeCalls.Load() == 0 {
		t.Fatalf("expected immediate confirmation probe after 2 distinct destination hosts failed")
	}
}

// 2. Hard entry blackhole -> fast switch to healthy sibling, 0 direct leaks.
func TestHardEntryBlackholeFailsOverFast(t *testing.T) {
	a := newFakeOutbound("ovh-s3-a")
	b := newFakeOutbound("ovh-s3-b")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds: []string{"ovh-s3-a", "ovh-s3-b"},
		Tiers:     map[string]int{"ovh-s3-a": 0, "ovh-s3-b": 0},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-s3-a": {Entry: "jms-b", Exit: "ovh"},
			"ovh-s3-b": {Entry: "jms-c", Exit: "ovh"},
		},
		Failover: FailoverOptions{FailureLimit: 2},
	})
	defer cleanup()

	a.setErr(errors.New("i/o timeout"))
	for i := 0; i < 2; i++ {
		m, rel, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "api.github.com"})
		if err != nil {
			t.Fatalf("SelectForRoute: %v", err)
		}
		_, _ = m.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("api.github.com:443"))
		rel()
	}
	if got := g.Selected(N.NetworkTCP).Tag(); got != "ovh-s3-b" {
		t.Fatalf("expected failover to ovh-s3-b, got %s", got)
	}
}

// 3. Common-mode carrier loss freezes switching & panic floor keeps proxy leaf.
func TestCommonModeCarrierFreezeAndPanicFloor(t *testing.T) {
	a := newFakeOutbound("ovh-s3-a")
	b := newFakeOutbound("ovh-s3-b")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds: []string{"ovh-s3-a", "ovh-s3-b"},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-s3-a": {Entry: "jms-b", Exit: "ovh", Carrier: "cn2-la"},
			"ovh-s3-b": {Entry: "jms-c", Exit: "ovh", Carrier: "cn2-la"},
		},
		Failover: FailoverOptions{FailureLimit: 2, CommonModeThreshold: 2},
	})
	defer cleanup()

	a.setErr(errors.New("timeout"))
	b.setErr(errors.New("timeout"))
	now := g.now()
	g.mu.Lock()
	g.applyFailureLocked(g.leaves["ovh-s3-a"], N.NetworkTCP, now, "fail")
	g.applyFailureLocked(g.leaves["ovh-s3-a"], N.NetworkTCP, now, "fail") // ejects a -> switches to b
	g.applyFailureLocked(g.leaves["ovh-s3-b"], N.NetworkTCP, now, "fail")
	g.applyFailureLocked(g.leaves["ovh-s3-b"], N.NetworkTCP, now, "fail") // common-mode freeze!
	g.mu.Unlock()

	snap := g.Snapshot()
	if !snap.CommonModeFrozen {
		t.Fatalf("expected CommonModeFrozen=true when both cn2-la leaves degrade together")
	}
	if snap.SelectedTCP == "" {
		t.Fatalf("panic floor violated: selectedTCP became empty")
	}
}

// 4. Passive TCP_INFO / throughput collapse steers new flows without killing healthy streams.
func TestPassiveThroughputQualitySteersNewFlows(t *testing.T) {
	a := newFakeOutbound("ovh-s3-a")
	b := newFakeOutbound("ovh-s3-b")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds: []string{"ovh-s3-a", "ovh-s3-b"},
		Tiers:     map[string]int{"ovh-s3-a": 0, "ovh-s3-b": 0},
		Failover:  FailoverOptions{ThroughputFloorKbps: 500, SwitchThreshold: 0.30},
	})
	defer cleanup()

	g.mu.RLock()
	la, lb := g.leaves["ovh-s3-a"], g.leaves["ovh-s3-b"]
	g.mu.RUnlock()

	// Both have identical 204 RTT (200ms), but a collapses to 160 Kbps (20 KB/s) while b runs 16 Mbps (2 MB/s).
	g.applyProbeResult(la, 0, la.activationGen, "", 0, 200*time.Millisecond, nil)
	g.applyProbeResult(lb, 0, lb.activationGen, "", 0, 200*time.Millisecond, nil)
	g.recordPassiveTransport(lb, N.NetworkTCP, tcpinfo.Snapshot{Valid: true, DeliveryRateBps: 16_000_000, RTT: 200 * time.Millisecond}, 0, 0)
	g.recordPassiveTransport(la, N.NetworkTCP, tcpinfo.Snapshot{Valid: true, DeliveryRateBps: 160_000, RTT: 200 * time.Millisecond, RcvOOOPack: 64}, 0, 0)

	if got := g.Selected(N.NetworkTCP).Tag(); got != "ovh-s3-b" {
		t.Fatalf("expected passive TCP_INFO collapse on a to steer new flows to ovh-s3-b, got %s", got)
	}
}

// 5. Same-tier, same-exit P2C + destination stickiness never crosses exit_domain.
func TestP2CAndDestinationStickinessRespectExitDomain(t *testing.T) {
	a := newFakeOutbound("ovh-s3-a")
	b := newFakeOutbound("ovh-s3-b")
	bare := newFakeOutbound("jms-s3-a")
	allowDeg := false
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b, bare}, Options{
		Outbounds:             []string{"ovh-s3-a", "ovh-s3-b", "jms-s3-a"},
		Tiers:                 map[string]int{"ovh-s3-a": 0, "ovh-s3-b": 0, "jms-s3-a": 1},
		FailureDomains:        map[string]FailureDomainOptions{"ovh-s3-a": {Entry: "jms-b", Exit: "ovh"}, "ovh-s3-b": {Entry: "jms-c", Exit: "ovh"}, "jms-s3-a": {Entry: "jms-b", Exit: ""}},
		DispatchMode:          "p2c_weighted",
		DestinationStickiness: badoption.Duration(time.Minute),
		AllowExitDegradation:  &allowDeg,
	})
	defer cleanup()

	first, rel, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "exchange.example"})
	if err != nil {
		t.Fatalf("SelectForRoute: %v", err)
	}
	rel()
	for i := 0; i < 10; i++ {
		again, rel2, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "exchange.example"})
		if err != nil {
			t.Fatalf("sticky SelectForRoute: %v", err)
		}
		rel2()
		if again.Tag() != first.Tag() {
			t.Fatalf("destination stickiness broke: got %s want %s", again.Tag(), first.Tag())
		}
		if again.Tag() == "jms-s3-a" {
			t.Fatalf("crossed exit_domain to bare leaf")
		}
	}

	// When both ovh leaves are ejected, allow_exit_degradation=false MUST fail closed
	// with ErrExitPinnedUnavailable and NEVER degrade to bare leaf jms-s3-a.
	g.mu.Lock()
	now := g.now()
	g.applyFailureLocked(g.leaves["ovh-s3-a"], N.NetworkTCP, now, "fail")
	g.applyFailureLocked(g.leaves["ovh-s3-a"], N.NetworkTCP, now, "fail")
	g.applyFailureLocked(g.leaves["ovh-s3-b"], N.NetworkTCP, now, "fail")
	g.applyFailureLocked(g.leaves["ovh-s3-b"], N.NetworkTCP, now, "fail")
	picked := g.pickBestLocked(N.NetworkTCP, now)
	g.mu.Unlock()
	if picked != nil {
		t.Fatalf("strict exit-pinned group must return nil when all matching leaves ejected, got %s (exit=%q)", picked.tag, picked.domains.Exit)
	}
	if _, _, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "exchange.example"}); !errors.Is(err, ErrExitPinnedUnavailable) {
		t.Fatalf("expected ErrExitPinnedUnavailable, got %v", err)
	}
	if bare.dialCount.Load() != 0 {
		t.Fatalf("bare leaf must never be dialed when ovh is down, got %d", bare.dialCount.Load())
	}
}

// 6. Payload-free staggered racing beats slow primary with strictly at-most-once payload delivery.
func TestPayloadFreeStaggeredRaceAtMostOnce(t *testing.T) {
	slow := newFakeOutbound("ovh-s3-slow")
	slow.dialDelay = 300 * time.Millisecond
	fast := newFakeOutbound("ovh-s3-fast")
	fast.dialDelay = 5 * time.Millisecond
	g, cleanup := buildTestGroup(t, []*fakeOutbound{slow, fast}, Options{
		Outbounds: []string{"ovh-s3-slow", "ovh-s3-fast"},
		Tiers:     map[string]int{"ovh-s3-slow": 0, "ovh-s3-fast": 0},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-s3-slow": {Entry: "jms-b", Exit: "ovh"},
			"ovh-s3-fast": {Entry: "jms-c", Exit: "ovh"},
		},
		StaggerRace: StaggerRaceOptions{
			Enabled:     true,
			MinDelay:    badoption.Duration(25 * time.Millisecond),
			MaxDelay:    badoption.Duration(50 * time.Millisecond),
			BudgetRatio: 0.5,
		},
	})
	defer cleanup()

	start := time.Now()
	m, rel, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "api.openai.com"})
	if err != nil {
		t.Fatalf("SelectForRoute: %v", err)
	}
	defer rel()
	conn, err := m.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("api.openai.com:443"))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	if elapsed := time.Since(start); elapsed > 180*time.Millisecond {
		t.Fatalf("expected fast racer to win in <180ms, took %v", elapsed)
	}
	// Write a non-idempotent payload exactly once and read exact echo back.
	msg := []byte("POST /order id=42")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	reply := make([]byte, len(msg))
	if _, err := conn.Read(reply); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(reply) != string(msg) {
		t.Fatalf("echo mismatch: %q", reply)
	}
	if g.Snapshot().HedgeWins == 0 {
		t.Fatalf("expected HedgeWins > 0")
	}
}

// 7. Per-network UDP independence & Referrer standby retention.
func TestUDPIndependenceAndReferrerStandby(t *testing.T) {
	tcpOnly := newFakeOutbound("tcp-only", N.NetworkTCP)
	dual := newFakeOutbound("dual-a", N.NetworkTCP, N.NetworkUDP)
	dualB := newFakeOutbound("dual-b", N.NetworkTCP, N.NetworkUDP)
	g, cleanup := buildTestGroup(t, []*fakeOutbound{tcpOnly, dual, dualB}, Options{
		Outbounds: []string{"tcp-only", "dual-a", "dual-b"},
		Tiers:     map[string]int{"tcp-only": 0, "dual-a": 0, "dual-b": 0},
		FailureDomains: map[string]FailureDomainOptions{
			"tcp-only": {Exit: "ovh"},
			"dual-a":   {Exit: "ovh"},
			"dual-b":   {Exit: "ovh"},
		},
	})
	defer cleanup()

	if got := g.Selected(N.NetworkTCP).Tag(); got != "tcp-only" {
		t.Fatalf("expected TCP selected tcp-only, got %s", got)
	}
	if got := g.Selected(N.NetworkUDP).Tag(); got != "dual-a" {
		t.Fatalf("expected UDP selected dual-a, got %s", got)
	}
	refs, dnsRefs := g.References()
	if len(dnsRefs) != 0 {
		t.Fatalf("unexpected dns refs: %v", dnsRefs)
	}
	if !slices.Contains(refs, "tcp-only") || !slices.Contains(refs, "dual-a") {
		t.Fatalf("expected active TCP & UDP tags in References(), got %v", refs)
	}
	if len(refs) < 3 {
		t.Fatalf("expected standby tag retained in References() for warm session keeping, got %v", refs)
	}
}

// 8. Close() against a blackholed probe completes well within 5s budget.
func TestClosePromptUnderBlackholedProbe(t *testing.T) {
	a := newFakeOutbound("ovh-s3-a")
	g, _ := buildTestGroup(t, []*fakeOutbound{a}, Options{
		Outbounds: []string{"ovh-s3-a"},
		Probe:     ProbeOptions{Interval: badoption.Duration(10 * time.Millisecond), Timeout: badoption.Duration(30 * time.Second)},
	})
	var started sync.WaitGroup
	started.Add(1)
	var once sync.Once
	g.probeFn = func(ctx context.Context, _ string, _ N.Dialer) (time.Duration, error) {
		once.Do(func() { started.Done() })
		<-ctx.Done()
		return 0, ctx.Err()
	}
	g.triggerBackgroundProbe("ovh-s3-a")
	started.Wait()

	t0 := time.Now()
	if err := g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if d := time.Since(t0); d > 500*time.Millisecond {
		t.Fatalf("Close took too long under blackholed probe: %v", d)
	}
}

func TestPassiveTTFBAndP2CReferences(t *testing.T) {
	a := newFakeOutbound("a", N.NetworkTCP)
	b := newFakeOutbound("b", N.NetworkTCP)
	c := newFakeOutbound("c", N.NetworkTCP)
	grp, _ := buildTestGroup(t, []*fakeOutbound{a, b, c}, Options{
		Outbounds:    []string{"a", "b", "c"},
		Default:      "a",
		DispatchMode: "p2c_weighted",
		Tiers:        map[string]int{"a": 0, "b": 0, "c": 0},
		FailureDomains: map[string]FailureDomainOptions{
			"a": {Exit: "ovh"},
			"b": {Exit: "ovh"},
			"c": {Exit: "ovh"},
		},
		Probe: ProbeOptions{Interval: badoption.Duration(time.Hour)},
	})

	// All 3 healthy P2C leaves must be returned in References() so ReferenceManager
	// keeps their warm h2mux/smux idle sessions alive.
	refs, _ := grp.References()
	for _, want := range []string{"a", "b", "c"} {
		if !slices.Contains(refs, want) {
			t.Fatalf("expected P2C leaf %q in References(), got %v", want, refs)
		}
	}

	// Simulate warm mux instant dial (<1ms) on "a" followed by slow passive TTFB (1200ms)
	// while "b" has fast passive TTFB (180ms).
	grp.recordEntryDialResult(grp.leaves["a"], N.NetworkTCP, 100*time.Microsecond, nil)
	if grp.leaves["a"].tcp.hasSample {
		t.Fatalf("instant warm mux dial (<15ms) must not overwrite RTT EWMA")
	}
	grp.recordPassiveTTFB(grp.leaves["b"], N.NetworkTCP, 180*time.Millisecond)
	grp.recordPassiveTTFB(grp.leaves["a"], N.NetworkTCP, 1200*time.Millisecond)
	if got := grp.Selected(N.NetworkTCP).Tag(); got != "b" {
		t.Fatalf("expected passive TTFB to steer future flows to fast sibling b, got %q", got)
	}
}

func TestConcurrencyAwareStickinessAndClioTelemetry(t *testing.T) {
	dir := t.TempDir()
	a := newFakeOutbound("ovh-gia-a", N.NetworkTCP)
	b := newFakeOutbound("ovh-gia-b", N.NetworkTCP)
	grp, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds:             []string{"ovh-gia-a", "ovh-gia-b"},
		Default:               "ovh-gia-a",
		DispatchMode:          "p2c_weighted",
		DestinationStickiness: badoption.Duration(30 * time.Second),
		Tiers:                 map[string]int{"ovh-gia-a": 0, "ovh-gia-b": 0},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-gia-a": {Entry: "gia-a", Exit: "ovh"},
			"ovh-gia-b": {Entry: "gia-b", Exit: "ovh"},
		},
		Probe: ProbeOptions{Interval: badoption.Duration(time.Hour)},
		Telemetry: TelemetryOptions{
			Dir:            dir,
			Retain:         badoption.Duration(time.Hour),
			RotateInterval: badoption.Duration(10 * time.Minute),
			SegmentBytes:   4096,
			MaxBytes:       16384,
			RollupInterval: badoption.Duration(time.Hour),
			SampleRate:     1.0,
		},
	})
	defer cleanup()

	md := adapter.InboundContext{Domain: "speed.cloudflare.com"}
	// First flow pins speed.cloudflare.com to one leaf.
	m1, rel1, err := grp.SelectForRoute(N.NetworkTCP, md)
	if err != nil {
		t.Fatalf("SelectForRoute 1: %v", err)
	}
	c1, err := m1.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("speed.cloudflare.com:443"))
	if err != nil {
		rel1()
		t.Fatalf("Dial 1: %v", err)
	}
	firstTag := m1.Tag()

	// While flow 1 is in-flight (inflight == 1), concurrent flows to the same
	// host must spill across siblings via P2C rather than all piling onto firstTag.
	sawSibling := false
	for i := 0; i < 16; i++ {
		m2, rel2, err := grp.SelectForRoute(N.NetworkTCP, md)
		if err != nil {
			t.Fatalf("SelectForRoute spill: %v", err)
		}
		if m2.Tag() != firstTag {
			sawSibling = true
		}
		rel2()
		if sawSibling {
			break
		}
	}
	if !sawSibling {
		t.Fatalf("expected concurrency-aware stickiness to spill to sibling leaf while %s is in-flight", firstTag)
	}
	_ = c1.Close()
	rel1()

	// Close group to trigger final metric_rollup flush and verify active.jsonl has records.
	if err := grp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	activeBytes, err := os.ReadFile(filepath.Join(dir, "active.jsonl"))
	if err != nil || len(activeBytes) == 0 {
		t.Fatalf("expected Clio active.jsonl records, err=%v len=%d", err, len(activeBytes))
	}
	if !strings.Contains(string(activeBytes), `"metric_rollup"`) || !strings.Contains(string(activeBytes), `"flow_sample"`) {
		t.Fatalf("expected metric_rollup and flow_sample in active.jsonl, got:\n%s", string(activeBytes))
	}
}

func TestLazyTierProbingAndStickinessThreshold(t *testing.T) {
	base := filepath.Join(t.TempDir(), "Application Support", "Stormbird")
	t0a := newFakeOutbound("t0-a", N.NetworkTCP)
	t0b := newFakeOutbound("t0-b", N.NetworkTCP)
	t1a := newFakeOutbound("t1-a", N.NetworkTCP)
	t2a := newFakeOutbound("t2-a", N.NetworkTCP)

	ctx := filemanager.WithDefault(context.Background(), base, base, 0, 0)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &fakeOutboundManager{
		outbounds: map[string]adapter.Outbound{
			"t0-a": t0a, "t0-b": t0b, "t1-a": t1a, "t2-a": t2a,
		},
	})

	// Reject unsafe probe URL and invalid stagger_race bounds.
	if _, err := New(ctx, nil, log.NewNOPFactory().NewLogger("ts"), "bad-url", Options{
		Outbounds: []string{"t0-a"},
		Probe:     ProbeOptions{URL: "http://user:pass@example.test/204"},
	}); err == nil {
		t.Fatalf("expected error for non-https/credential probe URL")
	}
	if _, err := New(ctx, nil, log.NewNOPFactory().NewLogger("ts"), "bad-race", Options{
		Outbounds:   []string{"t0-a"},
		StaggerRace: StaggerRaceOptions{Enabled: true, MinDelay: badoption.Duration(500 * time.Millisecond), MaxDelay: badoption.Duration(100 * time.Millisecond)},
	}); err == nil {
		t.Fatalf("expected error when min_delay > max_delay")
	}

	raw, err := New(ctx, nil, log.NewNOPFactory().NewLogger("ts"), "lazy-grp", Options{
		Outbounds:              []string{"t0-a", "t0-b", "t1-a", "t2-a"},
		Default:                "t0-a",
		DispatchMode:           "p2c_weighted",
		DestinationStickiness:  badoption.Duration(time.Minute),
		StickySpillConcurrency: 3,
		Tiers:                  map[string]int{"t0-a": 0, "t0-b": 0, "t1-a": 1, "t2-a": 2},
		FailureDomains: map[string]FailureDomainOptions{
			"t0-a": {Entry: "e0a", Exit: "ovh"},
			"t0-b": {Entry: "e0b", Exit: "ovh"},
			"t1-a": {Entry: "e1a", Exit: "other"},
			"t2-a": {Entry: "e2a", Exit: "other"},
		},
		Probe: ProbeOptions{
			URL:       "https://example.test/204",
			Interval:  badoption.Duration(time.Hour),
			LazyTiers: true,
			Owner:     "tier_sticky:primary",
		},
		Telemetry: TelemetryOptions{
			Dir:            "sb-telemetry",
			RollupInterval: badoption.Duration(time.Hour),
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	grp := raw.(*Group)
	// Must not touch disk before StartStateStarted.
	resolvedDir := filepath.Join(base, "sb-telemetry")
	if _, statErr := os.Stat(resolvedDir); !os.IsNotExist(statErr) {
		t.Fatalf("New() touched telemetry dir before Start: %v", statErr)
	}
	probed := map[string]int{}
	var probeMu sync.Mutex
	grp.probeFn = func(_ context.Context, _ string, cand N.Dialer) (time.Duration, error) {
		probeMu.Lock()
		if out, ok := cand.(adapter.Outbound); ok {
			probed[out.Tag()]++
		}
		probeMu.Unlock()
		return 40 * time.Millisecond, nil
	}
	scope := adapter.NewScope(ctx, log.NewNOPFactory().NewLogger("ts"))
	if err := grp.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := grp.Start(adapter.StartStateStarted, scope); err != nil {
		t.Fatalf("Started: %v", err)
	}
	defer grp.Close()

	// Lazy URLTest must probe ONLY Tier 0 (t0-a, t0-b) and NEVER touch t1-a or t2-a.
	res, err := grp.URLTest(context.Background())
	if err != nil {
		t.Fatalf("URLTest: %v", err)
	}
	if len(res) != 2 || res["t0-a"] == 0 || res["t0-b"] == 0 {
		t.Fatalf("expected only tier-0 probes, got res=%v", res)
	}
	probeMu.Lock()
	if probed["t1-a"] != 0 || probed["t2-a"] != 0 {
		t.Fatalf("lazy tier probing must not probe lower tiers while tier-0 is healthy: %v", probed)
	}
	probeMu.Unlock()

	// When both Tier-0 leaves are ejected, lazyProbeTargetsLocked wakes Tier 1 only (still not Tier 2).
	now := grp.now()
	grp.mu.Lock()
	grp.leaves["t0-a"].tcp.ejectedUntil = now.Add(time.Minute)
	grp.leaves["t0-b"].tcp.ejectedUntil = now.Add(time.Minute)
	wake := grp.lazyProbeTargetsLocked(now)
	grp.mu.Unlock()
	if !slices.Equal(wake, []string{"t1-a"}) {
		t.Fatalf("expected tier-1 wakeup only when tier-0 ejected, got %v", wake)
	}

	// Stickiness threshold = 3: inflight=1 and inflight=2 stay pinned (hit), inflight=3 spills.
	grp.mu.Lock()
	grp.leaves["t0-a"].tcp.ejectedUntil = time.Time{}
	grp.leaves["t0-b"].tcp.ejectedUntil = time.Time{}
	grp.selectedTCP = grp.leaves["t0-a"]
	grp.sticky["pinned.example.test"] = stickyEntry{tag: "t0-a", expiresAt: now.Add(time.Minute)}
	grp.leaves["t0-a"].inflight.adjust("pinned.example.test", 2)
	p1, _, err := grp.chooseForRouteLocked(N.NetworkTCP, "pinned.example.test")
	grp.mu.Unlock()
	if err != nil || p1.tag != "t0-a" {
		t.Fatalf("expected sticky hit at inflight=2 (< threshold 3), got %v err=%v", p1, err)
	}
	grp.mu.Lock()
	grp.leaves["t0-a"].inflight.adjust("pinned.example.test", 1)
	defer grp.leaves["t0-a"].inflight.adjust("pinned.example.test", -3)
	_, _, _ = grp.chooseForRouteLocked(N.NetworkTCP, "pinned.example.test")
	grp.mu.Unlock()
	grp.telemetry.mu.Lock()
	hits, concSpills := grp.telemetry.stickyHits, grp.telemetry.stickySpillsConcurrency
	grp.telemetry.mu.Unlock()
	if hits < 1 || concSpills < 1 {
		t.Fatalf("expected stickyHits>=1 and stickySpillsConcurrency>=1, got hits=%d spills=%d", hits, concSpills)
	}
}

func TestExitPinnedOVHDownZeroLeakDualGroupAndUDP(t *testing.T) {
	ovhA := newFakeOutbound("ovh-gia-a")
	ovhB := newFakeOutbound("ovh-gt-b")
	bare := newFakeOutbound("bare-v1")

	telDir := filepath.Join(t.TempDir(), "sb-strict-tel")
	allowDegFalse := false
	allowDegTrue := true

	strictGroup, cleanupStrict := buildTestGroup(t, []*fakeOutbound{ovhA, ovhB, bare}, Options{
		Outbounds: []string{"ovh-gia-a", "ovh-gt-b", "bare-v1"},
		Tiers:     map[string]int{"ovh-gia-a": 0, "ovh-gt-b": 1, "bare-v1": 3},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-gia-a": {Entry: "jms-a", Exit: "ovh", Carrier: "cn2"},
			"ovh-gt-b":  {Entry: "jms-b", Exit: "ovh", Carrier: "cn2"},
			"bare-v1":   {Entry: "v1-a", Exit: "", Carrier: "v1"},
		},
		RequiredExit:          "ovh",
		AllowExitDegradation:  &allowDegFalse,
		DispatchMode:          "p2c_weighted",
		DestinationStickiness: badoption.Duration(time.Minute),
		StaggerRace:           StaggerRaceOptions{Enabled: true, MinDelay: badoption.Duration(20 * time.Millisecond), MaxDelay: badoption.Duration(50 * time.Millisecond)},
		Probe:                 ProbeOptions{Interval: badoption.Duration(time.Hour), LazyTiers: true},
		Failover:              FailoverOptions{FailureLimit: 2, CommonModeThreshold: 2},
		Telemetry:             TelemetryOptions{Dir: telDir, RollupInterval: badoption.Duration(time.Hour)},
	})
	defer cleanupStrict()

	generalGroup, cleanupGeneral := buildTestGroup(t, []*fakeOutbound{ovhA, ovhB, bare}, Options{
		Outbounds: []string{"ovh-gia-a", "ovh-gt-b", "bare-v1"},
		Tiers:     map[string]int{"ovh-gia-a": 0, "ovh-gt-b": 1, "bare-v1": 3},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-gia-a": {Entry: "jms-a", Exit: "ovh", Carrier: "cn2"},
			"ovh-gt-b":  {Entry: "jms-b", Exit: "ovh", Carrier: "cn2"},
			"bare-v1":   {Entry: "v1-a", Exit: "", Carrier: "v1"},
		},
		AllowExitDegradation: &allowDegTrue,
		Probe:                ProbeOptions{Interval: badoption.Duration(time.Hour), LazyTiers: true},
		Failover:             FailoverOptions{FailureLimit: 2, CommonModeThreshold: 10},
	})
	defer cleanupGeneral()

	// Simulate OVH outage: both OVH leaves fail dial (TCP & UDP) even though they share Carrier="cn2".
	ovhA.setErr(errors.New("ovh down"))
	ovhA.setUDPErr(errors.New("ovh udp down"))
	ovhB.setErr(errors.New("ovh down"))
	ovhB.setUDPErr(errors.New("ovh udp down"))

	// Drive entry dial failures on strictGroup until both OVH leaves eject.
	for i := 0; i < 6; i++ {
		if m, rel, err := strictGroup.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "strict.example"}); err == nil {
			_, _ = m.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("strict.example:443"))
			rel()
		}
		if m, rel, err := strictGroup.SelectForRoute(N.NetworkUDP, adapter.InboundContext{Domain: "strict.example"}); err == nil {
			_, _ = m.ListenPacket(context.Background(), M.ParseSocksaddr("strict.example:443"))
			rel()
		}
	}

	// Now strictGroup MUST fail closed with ErrExitPinnedUnavailable on TCP, UDP, and direct DialContext/ListenPacket.
	if _, _, err := strictGroup.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "strict.example"}); !errors.Is(err, ErrExitPinnedUnavailable) {
		t.Fatalf("TCP SelectForRoute must fail closed with ErrExitPinnedUnavailable, got %v", err)
	}
	if _, _, err := strictGroup.SelectForRoute(N.NetworkUDP, adapter.InboundContext{Domain: "strict.example"}); !errors.Is(err, ErrExitPinnedUnavailable) {
		t.Fatalf("UDP SelectForRoute must fail closed with ErrExitPinnedUnavailable, got %v", err)
	}
	if _, err := strictGroup.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("198.51.100.1:443")); !errors.Is(err, ErrExitPinnedUnavailable) {
		t.Fatalf("direct DialContext must propagate ErrExitPinnedUnavailable, got %v", err)
	}
	if _, err := strictGroup.ListenPacket(context.Background(), M.ParseSocksaddr("198.51.100.1:443")); !errors.Is(err, ErrExitPinnedUnavailable) {
		t.Fatalf("direct ListenPacket must propagate ErrExitPinnedUnavailable, got %v", err)
	}
	if bare.dialCount.Load() != 0 {
		t.Fatalf("strictGroup leaked %d dials to bare leaf while OVH was down", bare.dialCount.Load())
	}

	// Lazy probe targets and wakeup for strictGroup MUST NOT include bare-v1.
	strictGroup.mu.RLock()
	lazyTargets := strictGroup.lazyProbeTargetsLocked(strictGroup.now())
	wakeTargets := strictGroup.nextTierWakeupLocked(1, N.NetworkTCP, strictGroup.now())
	strictGroup.mu.RUnlock()
	if slices.Contains(lazyTargets, "bare-v1") || slices.Contains(wakeTargets, "bare-v1") {
		t.Fatalf("strictGroup must never wake/probe bare leaf: lazy=%v wake=%v", lazyTargets, wakeTargets)
	}

	// Telemetry must record exit_pinned_unavailable and Snapshot counter must be >= 4.
	strictGroup.telemetry.store.Load().Flush()
	rawTel, err := os.ReadFile(filepath.Join(telDir, "active.jsonl"))
	if err != nil {
		t.Fatalf("read strict telemetry: %v", err)
	}
	if !strings.Contains(string(rawTel), `"code":"exit_pinned_unavailable"`) || !strings.Contains(string(rawTel), `"required_exit":"ovh"`) {
		t.Fatalf("missing exit_pinned_unavailable event in telemetry:\n%s", string(rawTel))
	}
	snap := strictGroup.Snapshot()
	if snap.ExitPinnedUnavailable < 4 || snap.RequiredExit != "ovh" || snap.AllowExitDegradation {
		t.Fatalf("unexpected strict snapshot: pinnedUnavail=%d requiredExit=%q allowDeg=%v", snap.ExitPinnedUnavailable, snap.RequiredExit, snap.AllowExitDegradation)
	}

	// Meanwhile, generalGroup (allow_exit_degradation=true) degrades cleanly to bare-v1.
	for i := 0; i < 6; i++ {
		if m, rel, err := generalGroup.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "general.example"}); err == nil {
			conn, derr := m.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("general.example:443"))
			if derr == nil && conn != nil {
				_ = conn.Close()
			}
			rel()
		}
	}
	if sel := generalGroup.Selected(N.NetworkTCP); sel == nil || sel.Tag() != "bare-v1" {
		t.Fatalf("generalGroup must degrade to bare-v1 when OVH is down, got %v", sel)
	}
	if bare.dialCount.Load() == 0 {
		t.Fatalf("expected generalGroup to serve traffic via bare-v1")
	}

	// Once ovh-gia-a recovers via probe, strictGroup immediately resumes serving OVH traffic.
	ovhA.setErr(nil)
	ovhA.setUDPErr(nil)
	strictGroup.mu.RLock()
	la := strictGroup.leaves["ovh-gia-a"]
	strictGroup.mu.RUnlock()
	strictGroup.applyProbeResult(la, 0, la.activationGen, "", 0, 45*time.Millisecond, nil)
	m, rel, err := strictGroup.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "strict.example"})
	if err != nil {
		t.Fatalf("strictGroup failed to recover after ovh-gia-a probe: %v", err)
	}
	defer rel()
	if m.Tag() != "ovh-gia-a" {
		t.Fatalf("expected ovh-gia-a after recovery, got %s", m.Tag())
	}
}

func TestResolvedIPCoLocationPreference(t *testing.T) {
	a := newFakeOutbound("ovh-a")
	b := newFakeOutbound("ovh-b")
	c := newFakeOutbound("ovh-c")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b, c}, Options{
		Outbounds: []string{"ovh-a", "ovh-b", "ovh-c"},
		Default:   "ovh-a",
		Tiers:     map[string]int{"ovh-a": 0, "ovh-b": 0, "ovh-c": 0},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-a": {Entry: "e1", Exit: "ovh"},
			"ovh-b": {Entry: "e2", Exit: "ovh"},
			"ovh-c": {Entry: "e3", Exit: "ovh"},
		},
		StaggerRace: StaggerRaceOptions{Enabled: true, MinDelay: badoption.Duration(20 * time.Millisecond), MaxDelay: badoption.Duration(40 * time.Millisecond)},
		Failover:    FailoverOptions{StandbyCount: 1},
	})
	defer cleanup()

	// Make ovh-b faster than ovh-c on RTT, but co-located on the exact same resolved IP as ovh-a.
	g.mu.Lock()
	g.leaves["ovh-a"].tcp.ewmaMillis = 100
	g.leaves["ovh-a"].tcp.hasSample = true
	g.leaves["ovh-a"].lastRemoteIP = netip.MustParseAddr("198.51.100.10")
	g.leaves["ovh-b"].tcp.ewmaMillis = 105
	g.leaves["ovh-b"].tcp.hasSample = true
	g.leaves["ovh-b"].lastRemoteIP = netip.MustParseAddr("198.51.100.10") // co-located with ovh-a!
	g.leaves["ovh-c"].tcp.ewmaMillis = 115
	g.leaves["ovh-c"].tcp.hasSample = true
	g.leaves["ovh-c"].lastRemoteIP = netip.MustParseAddr("198.51.100.20") // distinct IP!
	primary, racer, err := g.chooseForRouteLocked(N.NetworkTCP, "race.example")
	g.mu.Unlock()
	if err != nil {
		t.Fatalf("chooseForRouteLocked: %v", err)
	}
	if primary.tag != "ovh-a" {
		t.Fatalf("expected primary ovh-a, got %s", primary.tag)
	}
	if racer == nil || racer.tag != "ovh-c" {
		t.Fatalf("expected racer to prefer distinct resolved IP ovh-c over co-located ovh-b, got %v", racer)
	}
	refs, _ := g.References()
	if !slices.Contains(refs, "ovh-c") || slices.Contains(refs, "ovh-b") {
		t.Fatalf("expected standby References() to prefer distinct IP ovh-c over co-located ovh-b, got %v", refs)
	}

	// If ovh-c also resolves to the same IP, overlap counter must increment.
	g.mu.Lock()
	g.leaves["ovh-c"].lastRemoteIP = netip.MustParseAddr("198.51.100.10")
	_, _, err = g.chooseForRouteLocked(N.NetworkTCP, "race2.example")
	g.mu.Unlock()
	if err != nil {
		t.Fatalf("chooseForRouteLocked overlap: %v", err)
	}
	if got := g.Snapshot().ResolvedIPOverlaps; got == 0 {
		t.Fatalf("expected ResolvedIPOverlaps > 0 when all siblings share primary IP")
	}
}

func TestLowCardinalityTierMetricsSnapshot(t *testing.T) {
	a := newFakeOutbound("ovh-a")
	b := newFakeOutbound("ovh-b")
	telDir := filepath.Join(t.TempDir(), "sb-metrics-tel")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds:             []string{"ovh-a", "ovh-b"},
		Tiers:                 map[string]int{"ovh-a": 0, "ovh-b": 1},
		DestinationStickiness: badoption.Duration(time.Minute),
		Telemetry:             TelemetryOptions{Dir: telDir, RollupInterval: badoption.Duration(time.Hour)},
	})
	defer cleanup()

	m, rel, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "metrics.example"})
	if err != nil {
		t.Fatalf("SelectForRoute: %v", err)
	}
	c, err := m.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("metrics.example:443"))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = c.Close()
	rel()

	// Second route hits destination stickiness.
	_, rel2, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: "metrics.example"})
	if err != nil {
		t.Fatalf("SelectForRoute 2: %v", err)
	}
	rel2()

	// Record a synthetic TCP_INFO observation on tier 0 and a probe.
	g.mu.RLock()
	la := g.leaves["ovh-a"]
	g.mu.RUnlock()
	g.recordFlowMetrics(la, true, tcpinfo.Snapshot{Valid: true, RTT: 75 * time.Millisecond, TotalRetrans: 2}, true, false)
	g.applyProbeResult(la, 0, la.activationGen, "", 0, 50*time.Millisecond, nil)

	snap := g.Snapshot()
	if snap.Stickiness.Hit < 1 || snap.Stickiness.Miss < 1 {
		t.Fatalf("expected stickiness miss>=1 hit>=1, got %+v", snap.Stickiness)
	}
	if snap.Telemetry == nil || snap.TelemetryStoreName != "sb-metrics-tel" {
		t.Fatalf("expected telemetry store stats in snapshot, got stats=%+v name=%q", snap.Telemetry, snap.TelemetryStoreName)
	}
	if len(snap.TierMetrics) != 2 || snap.TierMetrics[0].Tier != 0 {
		t.Fatalf("unexpected tierMetrics: %+v", snap.TierMetrics)
	}
	t0 := snap.TierMetrics[0]
	if t0.FlowsOK < 2 || t0.TCPInfoOK < 1 || t0.TCPRetransTotal != 2 || t0.ProbeOK != 1 || t0.TCPRTTCount != 1 {
		t.Fatalf("unexpected tier-0 metrics: %+v", t0)
	}
	// 75ms falls in <=100ms bucket (index 2) and all higher buckets, not <=50ms (index 1).
	if t0.TCPRTTBuckets[1] != 0 || t0.TCPRTTBuckets[2] != 1 || t0.TCPRTTBuckets[len(t0.TCPRTTBuckets)-1] != 1 {
		t.Fatalf("unexpected RTT histogram buckets for 75ms: %v", t0.TCPRTTBuckets)
	}
}

func TestReviewFixesExitPinCarrierFreezePreDialUDPSnapshotAndBounds(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	// Finding #4: Carrier freeze must NOT strand traffic on dead tier-0 pinned leaves
	// when a healthy tier-1 leaf on the same required_exit exists.
	t0a := newFakeOutbound("ovh-t0-a")
	t0b := newFakeOutbound("ovh-t0-b")
	t1a := newFakeOutbound("ovh-t1-a")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{t0a, t0b, t1a}, Options{
		Outbounds:    []string{"ovh-t0-a", "ovh-t0-b", "ovh-t1-a"},
		Default:      "ovh-t0-a",
		RequiredExit: "ovh",
		Tiers:        map[string]int{"ovh-t0-a": 0, "ovh-t0-b": 0, "ovh-t1-a": 1},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-t0-a": {Entry: "e1", Exit: "ovh", Carrier: "c1"},
			"ovh-t0-b": {Entry: "e2", Exit: "ovh", Carrier: "c1"},
			"ovh-t1-a": {Entry: "e3", Exit: "ovh", Carrier: "c2"},
		},
		Failover: FailoverOptions{
			FailureLimit:        1,
			CommonModeThreshold: 2,
		},
	})
	defer cleanup()
	g.mu.Lock()
	g.nowFn = func() time.Time { return now }
	la0, lb0, la1 := g.leaves["ovh-t0-a"], g.leaves["ovh-t0-b"], g.leaves["ovh-t1-a"]
	g.mu.Unlock()

	g.recordEntryDialResult(la0, N.NetworkTCP, 5*time.Millisecond, errors.New("dial failed"))
	g.recordEntryDialResult(lb0, N.NetworkTCP, 5*time.Millisecond, errors.New("dial failed"))
	g.mu.RLock()
	frozen := g.commonModeFrozen
	ejA := g.isEjectedLocked(la0, N.NetworkTCP, now)
	ejB := g.isEjectedLocked(lb0, N.NetworkTCP, now)
	sel := g.selectedTagLocked(N.NetworkTCP)
	g.mu.RUnlock()
	if frozen {
		t.Fatalf("strict exit-pinned group must not enter commonModeFrozen on confirmed tier-0 failure")
	}
	if !ejA || !ejB {
		t.Fatalf("both failed tier-0 pinned leaves must be ejected")
	}
	if sel != "ovh-t1-a" {
		t.Fatalf("expected failover to healthy tier-1 pinned leaf ovh-t1-a, got %q", sel)
	}

	// Finding #12: Snapshot MUST marshal cleanly to JSON even with ejected leaves (+Inf sanitized).
	snap := g.Snapshot()
	if _, err := json.Marshal(snap); err != nil {
		t.Fatalf("GroupSnapshot with ejected leaves must be JSON-encodable, got %v", err)
	}

	// Finding #14: Arbitrary out-of-range tier IDs collapse into overflow tier -1 (bounded series).
	for _, tier := range []int{99, 100, 101, 500} {
		g.mu.Lock()
		g.tierMetricsLocked(tier).flowsOK++
		g.mu.Unlock()
	}
	snap = g.Snapshot()
	if len(snap.TierMetrics) > 6 {
		t.Fatalf("expected bounded <= 6 tier metric buckets, got %d", len(snap.TierMetrics))
	}

	// Finding #6: Ejecting the selected pinned leaf AFTER SelectForRoute and BEFORE DialContext
	// must fail closed with ErrExitPinnedUnavailable instead of dialing the ejected leaf.
	member, rel, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{})
	if err != nil {
		t.Fatalf("SelectForRoute(ovh-t1-a): %v", err)
	}
	defer rel()
	g.recordEntryDialResult(la1, N.NetworkTCP, 5*time.Millisecond, errors.New("t1 down"))
	if _, err := member.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443)); !errors.Is(err, ErrExitPinnedUnavailable) {
		t.Fatalf("expected pre-dial revalidation ErrExitPinnedUnavailable, got %v", err)
	}

	// Finding #8: With strict_tiers=false, sameTierExitSiblingsLocked must still require equal tier.
	strictFalse := false
	gNoStrict, cleanupNoStrict := buildTestGroup(t, []*fakeOutbound{t0a, t0b, t1a}, Options{
		Outbounds:    []string{"ovh-t0-a", "ovh-t0-b", "ovh-t1-a"},
		Default:      "ovh-t0-a",
		RequiredExit: "ovh",
		StrictTiers:  &strictFalse,
		Tiers:        map[string]int{"ovh-t0-a": 0, "ovh-t0-b": 0, "ovh-t1-a": 1},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-t0-a": {Entry: "e1", Exit: "ovh"},
			"ovh-t0-b": {Entry: "e2", Exit: "ovh"},
			"ovh-t1-a": {Entry: "e3", Exit: "ovh"},
		},
	})
	defer cleanupNoStrict()
	gNoStrict.mu.RLock()
	sibs := gNoStrict.sameTierExitSiblingsLocked(gNoStrict.leaves["ovh-t0-a"], N.NetworkTCP, now)
	gNoStrict.mu.RUnlock()
	if len(sibs) != 1 || sibs[0].tag != "ovh-t0-b" {
		t.Fatalf("expected only same-tier sibling [ovh-t0-b], got %d", len(sibs))
	}

	// Finding #7: UDP-only leaf at tier 0 must not hijack TCP lazyProbeTargetsLocked.
	udpOnly := newFakeOutbound("ovh-udp-only", N.NetworkUDP)
	tcpLeaf := newFakeOutbound("ovh-tcp-t1", N.NetworkTCP)
	gLazy, cleanupLazy := buildTestGroup(t, []*fakeOutbound{udpOnly, tcpLeaf}, Options{
		Outbounds:    []string{"ovh-udp-only", "ovh-tcp-t1"},
		Default:      "ovh-tcp-t1",
		RequiredExit: "ovh",
		Tiers:        map[string]int{"ovh-udp-only": 0, "ovh-tcp-t1": 1},
		FailureDomains: map[string]FailureDomainOptions{
			"ovh-udp-only": {Exit: "ovh"},
			"ovh-tcp-t1":   {Exit: "ovh"},
		},
		Probe: ProbeOptions{LazyTiers: true},
	})
	defer cleanupLazy()
	gLazy.mu.RLock()
	lazyTargets := gLazy.lazyProbeTargetsLocked(now)
	gLazy.mu.RUnlock()
	if !slices.Equal(lazyTargets, []string{"ovh-tcp-t1"}) {
		t.Fatalf("expected lazy TCP probe targets [ovh-tcp-t1] excluding UDP-only leaf, got %v", lazyTargets)
	}
}

func TestProbeTagsScopedUsesDefaultProbeWhenHookNil(t *testing.T) {
	leaf := newFakeOutbound("leaf-default-probe")
	leaf.setErr(errors.New("dial reached default probe"))
	g, cleanup := buildTestGroup(t, []*fakeOutbound{leaf}, Options{
		Outbounds: []string{"leaf-default-probe"},
		Default:   "leaf-default-probe",
		Tiers:     map[string]int{"leaf-default-probe": 0},
		Probe:     ProbeOptions{Timeout: badoption.Duration(2 * time.Second)},
	})
	defer cleanup()

	// Production groups leave probeFn nil and must execute defaultURLTestProbe
	// via runProbe instead of dereferencing nil probeFn (which crashes iOS
	// NetworkExtension under PLCrashReporter).
	if g.probeFn != nil {
		t.Fatalf("expected nil probeFn by default")
	}
	_, err := g.URLTest(context.Background())
	if err != nil {
		t.Fatalf("URLTest returned unexpected error: %v", err)
	}
	if got := leaf.dialCount.Load(); got != 1 {
		t.Fatalf("expected default probe to dial leaf once, got dialCount=%d", got)
	}
}
