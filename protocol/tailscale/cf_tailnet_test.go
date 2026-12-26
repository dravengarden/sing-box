//go:build with_gvisor

package tailscale

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
)

func TestCFTailnetNilOrLegacyOnlyPreservesLegacyBehavior(t *testing.T) {
	rt, err := newCFTailnetRuntime(nil)
	if err != nil || rt != nil {
		t.Fatalf("nil options: rt=%v err=%v", rt, err)
	}
	if rt.Mode() != controlws.ModeLegacyOnly {
		t.Fatalf("expected legacy_only for nil runtime")
	}

	legacy, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
		Mode: "legacy_only",
		CFDerpRegions: []option.TailscaleCFDerpRegion{
			{RegionID: 901, WSURL: "wss://tailnet.stormbird.xyz/v1/derp/901/ws"},
		},
	})
	if err != nil {
		t.Fatalf("legacy_only init failed: %v", err)
	}
	if _, useWS := legacy.resolveRegionWS(901); useWS {
		t.Fatalf("legacy_only must never route CF regions over WebSocket")
	}
}

func TestCFTailnetCanaryShed4029AndWatchdogAutoRollback(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "clio-tailnet.jsonl")
	receiptPath := filepath.Join(dir, "rollback.json")

	rt, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
		Mode:                  "cf_canary_guarded",
		ControlURL:            "https://tailnet-staging.stormbird.xyz",
		TelemetryLogPath:      logPath,
		QuotaShedCooldownSecs: 600,
		CFDerpRegions: []option.TailscaleCFDerpRegion{
			{RegionID: 901, WSURL: "wss://tailnet-staging.stormbird.xyz/v1/derp/901/ws"},
		},
		Watchdog: &option.TailscaleCFWatchdogOpts{
			MaxConsecutiveFailures: 2,
			MaxDerpProbeRTTMs:      500,
			ReceiptPath:            receiptPath,
		},
	})
	if err != nil {
		t.Fatalf("newCFTailnetRuntime: %v", err)
	}

	now := time.Unix(1_800_000_000, 0)
	rt.nowFn = func() time.Time { return now }

	// Legacy region 900 stays TCP+TLS; opted-in CF region 901 uses WebSocket.
	if _, useWS := rt.resolveRegionWS(900); useWS {
		t.Fatalf("legacy region 900 must stay TCP+TLS")
	}
	if gotURL, useWS := rt.resolveRegionWS(901); !useWS || gotURL == "" {
		t.Fatalf("CF region 901 should route over WebSocket in cf_canary_guarded mode")
	}

	// 4029 shed immediately demotes region 901 for cooldown so peer falls back to legacy DERP.
	rt.onQuotaShed4029(901)
	if _, useWS := rt.resolveRegionWS(901); useWS {
		t.Fatalf("region 901 must be shed during 4029 cooldown")
	}
	now = now.Add(601 * time.Second)
	if _, useWS := rt.resolveRegionWS(901); !useWS {
		t.Fatalf("region 901 should recover after cooldown expires")
	}

	// Sustained failures trigger automatic watchdog rollback to legacy_only, disabling CF WS routing.
	rolled1, _ := rt.ObserveHealth(controlws.HealthSample{
		At:               now,
		ControlConnected: false,
		LkgStatus:        controlws.LkgActive,
		DerpProbeOK:      true,
	})
	if rolled1 {
		t.Fatalf("unexpected rollback on first failure")
	}
	rolled2, rec := rt.ObserveHealth(controlws.HealthSample{
		At:               now.Add(time.Minute),
		ControlConnected: false,
		LkgStatus:        controlws.LkgActive,
		DerpProbeOK:      true,
	})
	if !rolled2 || rec == nil || rt.Mode() != controlws.ModeLegacyOnly {
		t.Fatalf("expected auto-rollback to legacy_only: rolled=%v mode=%s rec=%+v", rolled2, rt.Mode(), rec)
	}
	if _, useWS := rt.resolveRegionWS(901); useWS {
		t.Fatalf("after watchdog rollback to legacy_only, CF region 901 must NOT use WebSocket")
	}
	prom := rt.Telemetry().RenderPrometheus()
	if !strings.Contains(prom, "stormbird_tailnet_derp_4029_sheds_total 1") ||
		!strings.Contains(prom, "stormbird_tailnet_watchdog_rollbacks_total 1") {
		t.Fatalf("missing expected telemetry metrics:\n%s", prom)
	}
}

func TestCFTailnetControlIdentityAndGetter(t *testing.T) {
	dir := t.TempDir()
	rootPub, _, _ := ed25519.GenerateKey(nil)
	authPub, authPriv, _ := ed25519.GenerateKey(nil)
	machPub, machPriv, _ := ed25519.GenerateKey(nil)

	nowMs := uint64(time.Now().UnixMilli())
	cert := controlws.DeviceCert{
		Version:       1,
		StableID:      "peer-a",
		Generation:    1,
		MachineKeyHex: hex.EncodeToString(machPub),
		AuthEpoch:     1,
		IssuedAtMs:    nowMs,
		ExpiresAtMs:   nowMs + 3600_000,
	}
	env, err := controlws.SignEnvelope(cert, controlws.DomainDeviceCert, "auth-1", authPriv)
	if err != nil {
		t.Fatalf("sign cert: %v", err)
	}
	certBytes, _ := json.Marshal(env)
	certPath := filepath.Join(dir, "device-cert.json")
	keyPath := filepath.Join(dir, "machine.key")
	if err := os.WriteFile(certPath, certBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(machPriv.Seed())), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. cf_shadow keeps ControlClientGetter == nil so Headscale runs unchanged.
	shadow, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
		Mode:                    "cf_shadow",
		ControlURL:              "https://tailnet-staging.stormbird.xyz",
		AuthorityPublicKeyHex:   hex.EncodeToString(authPub),
		OfflineRootPublicKeyHex: hex.EncodeToString(rootPub),
		DeviceCertPath:          certPath,
		MachineKeyPath:          keyPath,
		MonotonicStorePath:      filepath.Join(dir, "mono.json"),
	})
	if err != nil {
		t.Fatalf("shadow runtime init: %v", err)
	}
	if shadow.ControlClientGetter(nil) != nil {
		t.Fatal("cf_shadow must NOT override tsnet ControlClientGetter")
	}

	// 2. cf_canary_guarded with verified DeviceCert installs ControlClientGetter.
	canary, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
		Mode:                    "cf_canary_guarded",
		ControlURL:              "https://tailnet-staging.stormbird.xyz",
		AuthorityPublicKeyHex:   hex.EncodeToString(authPub),
		OfflineRootPublicKeyHex: hex.EncodeToString(rootPub),
		DeviceCertPath:          certPath,
		MachineKeyPath:          keyPath,
		MonotonicStorePath:      filepath.Join(dir, "mono2.json"),
	})
	if err != nil {
		t.Fatalf("canary runtime init: %v", err)
	}
	if canary.ControlClientGetter(nil) == nil {
		t.Fatal("expected non-nil ControlClientGetter in cf_canary_guarded mode")
	}
	// Calling InstallHooks twice (simulating endpoint hot-reload) MUST NOT panic.
	canary.InstallHooks()
	defer canary.uninstallHooks()
	canary.InstallHooks()

	// 3. Tampered DeviceCert signature is rejected fail-closed at startup.
	badEnv := *env
	badEnv.SignatureHex = strings.Repeat("00", 64)
	badBytes, _ := json.Marshal(&badEnv)
	badCertPath := filepath.Join(dir, "bad-cert.json")
	_ = os.WriteFile(badCertPath, badBytes, 0o600)
	if _, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
		Mode:                    "cf_canary_guarded",
		ControlURL:              "https://tailnet-staging.stormbird.xyz",
		AuthorityPublicKeyHex:   hex.EncodeToString(authPub),
		OfflineRootPublicKeyHex: hex.EncodeToString(rootPub),
		DeviceCertPath:          badCertPath,
		MachineKeyPath:          keyPath,
		MonotonicStorePath:      filepath.Join(dir, "mono-bad.json"),
	}); err == nil || !strings.Contains(err.Error(), "verify device_cert signature") {
		t.Fatalf("expected tampered DeviceCert signature error, got %v", err)
	}

	// 4. Omitting MonotonicStorePath when CF control credentials are present fails closed.
	if _, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
		Mode:                    "cf_canary_guarded",
		ControlURL:              "https://tailnet-staging.stormbird.xyz",
		AuthorityPublicKeyHex:   hex.EncodeToString(authPub),
		OfflineRootPublicKeyHex: hex.EncodeToString(rootPub),
		DeviceCertPath:          certPath,
		MachineKeyPath:          keyPath,
	}); err == nil || !strings.Contains(err.Error(), "monotonic_store_path") {
		t.Fatalf("expected missing monotonic_store_path error, got %v", err)
	}
}

type stubLegacyControlClient struct {
	loggedIn atomic.Bool
}

func (s *stubLegacyControlClient) Shutdown()                           {}
func (s *stubLegacyControlClient) Login(controlclient.LoginFlags)      { s.loggedIn.Store(true) }
func (s *stubLegacyControlClient) Logout(context.Context) error        { return nil }
func (s *stubLegacyControlClient) SetPaused(bool)                      {}
func (s *stubLegacyControlClient) AuthCantContinue() bool              { return false }
func (s *stubLegacyControlClient) SetHostinfo(*tailcfg.Hostinfo)       {}
func (s *stubLegacyControlClient) SetNetInfo(*tailcfg.NetInfo)         {}
func (s *stubLegacyControlClient) SetTKAHead(string)                   {}
func (s *stubLegacyControlClient) UpdateEndpoints([]tailcfg.Endpoint)  {}
func (s *stubLegacyControlClient) SetDiscoPublicKey(key.DiscoPublic)   {}
func (s *stubLegacyControlClient) SetIPForwardingBroken(bool)          {}
func (s *stubLegacyControlClient) ClientID() int64                     { return 42 }

func TestCFTailnetRuntimeWatchdogTriggersLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	rootPub, _, _ := ed25519.GenerateKey(nil)
	authPub, authPriv, _ := ed25519.GenerateKey(nil)
	machPub, machPriv, _ := ed25519.GenerateKey(nil)

	nowMs := uint64(time.Now().UnixMilli())
	cert := controlws.DeviceCert{
		Version:       1,
		StableID:      "peer-wd",
		Generation:    1,
		MachineKeyHex: hex.EncodeToString(machPub),
		AuthEpoch:     1,
		IssuedAtMs:    nowMs - 1000,
		ExpiresAtMs:   nowMs + 7*24*3600*1000,
	}
	certEnv, err := controlws.SignEnvelope(cert, controlws.DomainDeviceCert, "auth-1", authPriv)
	if err != nil {
		t.Fatalf("sign cert: %v", err)
	}
	proj := controlws.SecurityProjection{
		Version:        1,
		TrustEpoch:     1,
		PolicyRevision: 1,
		IssuedAtMs:     nowMs - 1000,
		NotAfterMs:     nowMs + 24*3600*1000,
		Devices: []controlws.AuthoritativeDevice{{
			StableID:      "peer-wd",
			GivenName:     "peer-wd",
			Generation:    1,
			MachineKeyHex: hex.EncodeToString(machPub),
			IPv4:          "100.64.20.1",
			IPv6:          "fd7a:115c:a1e0::20:1",
			AllowedIPs:    []string{"100.64.20.1/32"},
			PrimaryRoutes: []string{},
			Tags:          []string{},
			CapMap:        map[string][]string{},
			AuthEpoch:     1,
		}},
		RevokedStableIDs: []string{},
		MinAuthEpochs:    map[string]uint64{},
		PacketFilter:     []controlws.PacketFilterRule{},
		SSHPolicy:        controlws.SshPolicySnapshot{Enabled: false},
		DNSConfig:        controlws.DnsConfigSnapshot{MagicDNSSuffix: "hs.stormbird.xyz", Resolvers: []string{"100.100.100.100"}, SplitDNS: map[string][]string{}},
		DERPMap:          controlws.DerpMapSnapshot{Regions: map[string]controlws.DerpRegionSnapshot{}},
	}
	projEnv, err := controlws.SignEnvelope(proj, controlws.DomainProjection, "auth-1", authPriv)
	if err != nil {
		t.Fatalf("sign proj: %v", err)
	}

	var failLatency atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/derp/latency-check":
			if failLatency.Load() {
				http.Error(w, "cf edge down", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte("ok\n"))
		case "/v1/edge/challenge":
			_ = json.NewEncoder(w).Encode(controlws.ChallengeToken{
				Body: controlws.ChallengeBody{
					NonceHex:    "44442233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
					HostOrigin:  r.Host,
					IssuedAtMs:  nowMs,
					ExpiresAtMs: nowMs + 60_000,
				},
				MacHex: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
			})
		case "/v1/control/ws":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			ctx := r.Context()
			rawProj, _ := json.Marshal(map[string]any{"type": "projection", "envelope": projEnv})
			_ = c.Write(ctx, websocket.MessageText, rawProj)
			for {
				typ, data, err := c.Read(ctx)
				if err != nil {
					return
				}
				if typ == websocket.MessageText && string(data) == "ping" {
					_ = c.Write(ctx, websocket.MessageText, []byte("pong"))
				}
			}
		}
	}))
	defer srv.Close()

	certPath := filepath.Join(dir, "device-cert.json")
	keyPath := filepath.Join(dir, "machine.key")
	receiptPath := filepath.Join(dir, "rollback.json")
	certBytes, _ := json.Marshal(certEnv)
	_ = os.WriteFile(certPath, certBytes, 0o600)
	_ = os.WriteFile(keyPath, []byte(hex.EncodeToString(machPriv.Seed())), 0o600)

	rt, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
		Mode:                    "cf_canary_guarded",
		ControlURL:              srv.URL,
		AuthorityPublicKeyHex:   hex.EncodeToString(authPub),
		OfflineRootPublicKeyHex: hex.EncodeToString(rootPub),
		DeviceCertPath:          certPath,
		MachineKeyPath:          keyPath,
		MonotonicStorePath:      filepath.Join(dir, "mono.json"),
		CFDerpRegions:           []option.TailscaleCFDerpRegion{{RegionID: 901, WSURL: "ws://127.0.0.1/v1/derp/901/ws"}},
		Watchdog: &option.TailscaleCFWatchdogOpts{
			MaxConsecutiveFailures: 2,
			MaxDerpProbeRTTMs:      1000,
			ReceiptPath:            receiptPath,
		},
	})
	if err != nil {
		t.Fatalf("newCFTailnetRuntime: %v", err)
	}
	rt.probeInterval = 40 * time.Millisecond

	legacyStub := &stubLegacyControlClient{}
	var legacyAttempts atomic.Int32
	rt.fallbackFactory = func(_ controlclient.Options) (controlclient.Client, error) {
		if legacyAttempts.Add(1) == 1 {
			return nil, errors.New("transient legacy headscale init error")
		}
		return legacyStub, nil
	}

	getter := rt.ControlClientGetter(srv.Client())
	cc, err := getter(controlclient.Options{DiscoPublicKey: key.NewDisco().Public()})
	if err != nil {
		t.Fatalf("ControlClientGetter: %v", err)
	}
	defer cc.Shutdown()
	cc.Login(controlclient.LoginDefault)

	guarded, ok := cc.(*controlws.GuardedControlClient)
	if !ok {
		t.Fatalf("expected *controlws.GuardedControlClient in cf_canary_guarded mode, got %T", cc)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !guarded.Connected() {
		time.Sleep(15 * time.Millisecond)
	}
	if !guarded.Connected() {
		t.Fatalf("expected guarded CF control client connected before fault injection")
	}

	rollbackCh := make(chan *controlws.RollbackReceipt, 1)
	var sawFallbackErr atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt.StartWatchdog(ctx, func(rec *controlws.RollbackReceipt, fallbackErr error) {
		if fallbackErr != nil {
			sawFallbackErr.Store(true)
			return
		}
		rollbackCh <- rec
	})
	defer rt.StopWatchdog()

	// Fault injection: make CF Edge latency-check fail continuously.
	failLatency.Store(true)

	select {
	case rec := <-rollbackCh:
		if rec.Reason != "cf_derp_probe_failed" {
			t.Fatalf("unexpected rollback reason %q", rec.Reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("runtime watchdog failed to trigger automatic rollback")
	}

	if rt.Mode() != controlws.ModeLegacyOnly {
		t.Fatalf("expected ModeLegacyOnly after rollback, got %s", rt.Mode())
	}
	if !sawFallbackErr.Load() || legacyAttempts.Load() < 2 || !legacyStub.loggedIn.Load() || !guarded.IsRolledBack() {
		t.Fatalf("expected watchdog to report transient fallback failure and retry until legacy Login succeeds: sawErr=%v attempts=%d loggedIn=%v rolledBack=%v",
			sawFallbackErr.Load(), legacyAttempts.Load(), legacyStub.loggedIn.Load(), guarded.IsRolledBack())
	}
	if _, useWS := rt.resolveRegionWS(901); useWS {
		t.Fatalf("expected CF DERP WS disabled after watchdog rollback")
	}
	if _, err := os.Stat(receiptPath); err != nil {
		t.Fatalf("expected rollback receipt persisted at %s: %v", receiptPath, err)
	}
}

func TestCFTailnetWatchdogShutdownDoesNotSpuriouslyRollbackAndRetriesFallback(t *testing.T) {
	dir := t.TempDir()
	receiptPath := filepath.Join(dir, "shutdown-receipt.json")

	probeStarted := make(chan struct{}, 1)
	releaseProbe := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/derp/latency-check" {
			select {
			case probeStarted <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
				return
			case <-releaseProbe:
				_, _ = w.Write([]byte("ok\n"))
			}
		}
	}))
	defer srv.Close()
	defer close(releaseProbe)

	// 1. Endpoint shutdown canceling an in-flight probe must NOT persist a rollback receipt.
	rt, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
		Mode:       "cf_canary_guarded",
		ControlURL: srv.URL,
		Watchdog: &option.TailscaleCFWatchdogOpts{
			MaxConsecutiveFailures: 1,
			ReceiptPath:            receiptPath,
		},
	})
	if err != nil {
		t.Fatalf("newCFTailnetRuntime: %v", err)
	}
	rt.probeInterval = 25 * time.Millisecond
	// Verify ControlClientGetter records httpClient even for DERP-only canary.
	_ = rt.ControlClientGetter(srv.Client())

	var rolled atomic.Bool
	rt.StartWatchdog(context.Background(), func(_ *controlws.RollbackReceipt, _ error) {
		rolled.Store(true)
	})
	<-probeStarted
	rt.StopWatchdog()

	if rolled.Load() || rt.Mode() != controlws.ModeCFCanaryGuarded {
		t.Fatalf("shutdown triggered spurious rollback: rolled=%v mode=%s", rolled.Load(), rt.Mode())
	}
	if _, err := os.Stat(receiptPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("shutdown wrote unexpected rollback receipt: err=%v", err)
	}

	// 2. Sliding-window quota shed retains newest events past 64 sheds.
	now := time.Unix(1_900_000_000, 0)
	rt.nowFn = func() time.Time { return now }
	for i := 0; i < 70; i++ {
		now = now.Add(time.Second)
		rt.onQuotaShed4029(901)
	}
	now = now.Add(rt.shedCooldown - 5*time.Second)
	if got := rt.recentQuotaShedCount(now); got == 0 {
		t.Fatalf("expected newest sheds to survive cap eviction, got 0")
	}

	// 3. HTTP 429 Retry-After extends shed cooldown beyond default 15m (capped at 24h),
	//    and a subsequent WS 4029 (retryAfter=0) MUST NOT shorten an active longer shed.
	rt.regions[901] = "wss://tailnet.stormbird.xyz/v1/derp/901/ws"
	rt.onQuotaShed(901, 4*time.Hour)
	rt.onQuotaShed(901, 0)
	now = now.Add(30 * time.Minute)
	if _, useWS := rt.resolveRegionWS(901); useWS {
		t.Fatalf("expected region 901 to remain shed during 4h Retry-After cooldown even after later 4029")
	}
	now = now.Add(4 * time.Hour)
	if _, useWS := rt.resolveRegionWS(901); !useWS {
		t.Fatalf("expected region 901 to recover after 4h Retry-After expires")
	}

	// 4. Remote /derp/latency-check is paced to RemoteProbeIntervalSecs when healthy,
	//    and re-probed immediately if a single probe exceeded MaxDerpProbeRTTMs.
	var remoteHits atomic.Int32
	fastSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/derp/latency-check" {
			remoteHits.Add(1)
			_, _ = w.Write([]byte("ok\n"))
		}
	}))
	defer fastSrv.Close()
	pacedRT, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
		Mode:       "cf_canary_guarded",
		ControlURL: fastSrv.URL,
		Watchdog: &option.TailscaleCFWatchdogOpts{
			MaxConsecutiveFailures:  2,
			MaxDerpProbeRTTMs:       600,
			ProbeIntervalSecs:       30,
			RemoteProbeIntervalSecs: 300,
		},
	})
	if err != nil {
		t.Fatalf("paced runtime: %v", err)
	}
	t0 := time.Unix(2_000_000_000, 0)
	pacedRT.nowFn = func() time.Time { return t0 }
	_ = pacedRT.ControlClientGetter(fastSrv.Client())
	_ = pacedRT.collectHealthSample(context.Background())
	t0 = t0.Add(30 * time.Second)
	_ = pacedRT.collectHealthSample(context.Background())
	t0 = t0.Add(30 * time.Second)
	_ = pacedRT.collectHealthSample(context.Background())
	if got := remoteHits.Load(); got != 1 {
		t.Fatalf("expected exactly 1 remote Edge latency-check within 5m healthy window, got %d", got)
	}
	// Simulate a single transient high-RTT cached probe: next 30s tick MUST re-probe
	// remotely rather than reusing the stale high RTT and falsely rolling back.
	pacedRT.mu.Lock()
	pacedRT.lastRemoteRTTMs = 900
	pacedRT.mu.Unlock()
	t0 = t0.Add(30 * time.Second)
	s := pacedRT.collectHealthSample(context.Background())
	if got := remoteHits.Load(); got != 2 {
		t.Fatalf("expected immediate remote re-probe after high-RTT sample, got %d hits", got)
	}
	if s.DerpProbeRTTMs > 600 {
		t.Fatalf("expected fresh low-RTT sample to clear high-RTT spike, got %d ms", s.DerpProbeRTTMs)
	}
	t0 = t0.Add(5 * time.Minute)
	_ = pacedRT.collectHealthSample(context.Background())
	if got := remoteHits.Load(); got != 3 {
		t.Fatalf("expected 3rd remote Edge latency-check after 5m elapsed, got %d", got)
	}
}
