//go:build with_gvisor

package tailscale

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/control/controlws"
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
	}); err == nil {
		t.Fatal("expected tampered DeviceCert to be rejected fail-closed")
	}
}
