//go:build with_gvisor

package tailscale

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/types/key"
)

const defaultCFQuotaShedCooldown = 15 * time.Minute

var (
	cfHooksRegisterOnce sync.Once
	activeCFTailnet     atomic.Pointer[cfTailnetRuntime]
)

// cfTailnetRuntime manages opt-in Cloudflare stormbird-tailnet control-plane
// WebSocket bridging, DERP WebSocket routing, Edge-minted admission tokens,
// 4029 shed cooldowns, migration watchdog auto-rollback, and local
// Clio/Prometheus observability without disturbing legacy Headscale/DERP paths.
type cfTailnetRuntime struct {
	mu           sync.Mutex
	regions      map[int]string
	shedUntil    map[int]time.Time
	shedCooldown time.Duration
	watchdog     *controlws.MigrationWatchdog
	telemetry    *controlws.TelemetryRecorder
	edge         *controlws.EdgeClient
	verifier     *controlws.ClientVerifier
	keepalive    time.Duration
	tokenProv    *controlws.DerpTokenProvider
	nowFn        func() time.Time
}

func newCFTailnetRuntime(opts *option.TailscaleCFTailnetOptions) (*cfTailnetRuntime, error) {
	if opts == nil {
		return nil, nil
	}
	mode := controlws.RolloutMode(opts.Mode)
	if mode == "" {
		mode = controlws.ModeLegacyOnly
	}
	switch mode {
	case controlws.ModeLegacyOnly,
		controlws.ModeCFShadow,
		controlws.ModeCFCanaryGuarded,
		controlws.ModeCFPrimary:
	default:
		return nil, fmt.Errorf("invalid cf_tailnet.mode %q", opts.Mode)
	}

	regions := make(map[int]string, len(opts.CFDerpRegions))
	for _, r := range opts.CFDerpRegions {
		if r.RegionID <= 0 || r.WSURL == "" {
			return nil, fmt.Errorf("invalid cf_derp_regions entry: region_id=%d ws_url=%q", r.RegionID, r.WSURL)
		}
		regions[r.RegionID] = r.WSURL
	}

	cooldown := defaultCFQuotaShedCooldown
	if opts.QuotaShedCooldownSecs > 0 {
		cooldown = time.Duration(opts.QuotaShedCooldownSecs) * time.Second
	}

	wdCfg := controlws.DefaultWatchdogConfig()
	if opts.Watchdog != nil {
		if opts.Watchdog.MaxConsecutiveFailures > 0 {
			wdCfg.MaxConsecutiveFailures = opts.Watchdog.MaxConsecutiveFailures
		}
		if opts.Watchdog.MaxDerpProbeRTTMs > 0 {
			wdCfg.MaxDerpProbeRTTMs = opts.Watchdog.MaxDerpProbeRTTMs
		}
		if opts.Watchdog.MaxQuotaShedsPerWindow > 0 {
			wdCfg.MaxQuotaShedsPerWindow = opts.Watchdog.MaxQuotaShedsPerWindow
		}
		if opts.Watchdog.RollbackCooldownSecs > 0 {
			wdCfg.RollbackCooldown = time.Duration(opts.Watchdog.RollbackCooldownSecs) * time.Second
		}
		if opts.Watchdog.ReceiptPath != "" {
			wdCfg.ReceiptPath = opts.Watchdog.ReceiptPath
		}
	}

	tel := controlws.NewTelemetryRecorder(opts.TelemetryLogPath, 0)
	wd := controlws.NewMigrationWatchdog(mode, wdCfg, tel)

	var edge *controlws.EdgeClient
	var verifier *controlws.ClientVerifier
	if opts.ControlURL != "" && opts.DeviceCertPath != "" && opts.MachineKeyPath != "" {
		var err error
		edge, verifier, err = loadCFControlIdentity(opts)
		if err != nil {
			return nil, fmt.Errorf("cf_tailnet identity: %w", err)
		}
	}

	keepalive := controlws.DefaultControlKeepaliveInterval
	if opts.KeepaliveIntervalSecs > 0 {
		keepalive = time.Duration(opts.KeepaliveIntervalSecs) * time.Second
	}

	return &cfTailnetRuntime{
		regions:      regions,
		shedUntil:    make(map[int]time.Time),
		shedCooldown: cooldown,
		watchdog:     wd,
		telemetry:    tel,
		edge:         edge,
		verifier:     verifier,
		keepalive:    keepalive,
		nowFn:        time.Now,
	}, nil
}

func loadCFControlIdentity(opts *option.TailscaleCFTailnetOptions) (*controlws.EdgeClient, *controlws.ClientVerifier, error) {
	authPub, err := decodeEd25519PubHex(opts.AuthorityPublicKeyHex)
	if err != nil {
		return nil, nil, fmt.Errorf("authority_public_key_hex: %w", err)
	}
	rootPub, err := decodeEd25519PubHex(opts.OfflineRootPublicKeyHex)
	if err != nil {
		return nil, nil, fmt.Errorf("offline_root_public_key_hex: %w", err)
	}
	certRaw, err := os.ReadFile(opts.DeviceCertPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read device_cert_path: %w", err)
	}
	var env controlws.SignedEnvelope
	if err := json.Unmarshal(certRaw, &env); err != nil {
		return nil, nil, fmt.Errorf("parse device_cert envelope: %w", err)
	}
	if err := controlws.VerifyEnvelope(&env, controlws.DomainDeviceCert, authPub); err != nil {
		return nil, nil, fmt.Errorf("verify device_cert signature: %w", err)
	}
	var cert controlws.DeviceCert
	if err := json.Unmarshal(env.Payload, &cert); err != nil {
		return nil, nil, fmt.Errorf("parse device_cert payload: %w", err)
	}
	keyRaw, err := os.ReadFile(opts.MachineKeyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read machine_key_path: %w", err)
	}
	seedHex := strings.TrimSpace(string(keyRaw))
	seedBytes, err := hex.DecodeString(seedHex)
	if err != nil || len(seedBytes) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("machine_key_path must contain 32-byte hex Ed25519 seed")
	}
	machinePriv := ed25519.NewKeyFromSeed(seedBytes)

	cv, err := controlws.NewClientVerifier(rootPub, authPub, opts.MonotonicStorePath)
	if err != nil {
		return nil, nil, fmt.Errorf("init monotonic verifier: %w", err)
	}
	edge := &controlws.EdgeClient{
		BaseURL:     opts.ControlURL,
		DeviceCert:  &env,
		ParsedCert:  &cert,
		MachinePriv: machinePriv,
	}
	return edge, cv, nil
}

func decodeEd25519PubHex(raw string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("expected 32-byte hex Ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// InstallHooks activates per-region WebSocket routing ONLY when the current
// watchdog mode is cf_canary_guarded or cf_primary. When legacy_only or
// rolled back, every region falls back to unmodified legacy TCP+TLS DERP.
// Safe to call across hot-reloads or multiple endpoints without panicking on
// one-shot feature.Hook.Set.
func (r *cfTailnetRuntime) InstallHooks() {
	if r == nil || r.watchdog.Mode() == controlws.ModeLegacyOnly {
		activeCFTailnet.Store(nil)
		return
	}
	activeCFTailnet.Store(r)
	cfHooksRegisterOnce.Do(func() {
		derphttp.HookWebSocketRegionPolicy.Set(func(regionID int, _ *tailcfg.DERPNode, _ string) (string, bool) {
			cur := activeCFTailnet.Load()
			if cur == nil {
				return "", false
			}
			return cur.resolveRegionWS(regionID)
		})
		derphttp.HookQuotaShed4029.Set(func(regionID int) {
			if cur := activeCFTailnet.Load(); cur != nil {
				cur.onQuotaShed4029(regionID)
			}
		})
		derphttp.HookWebSocketKeepalivePong.Set(func(regionID int) {
			if cur := activeCFTailnet.Load(); cur != nil {
				cur.telemetry.RecordWSKeepalivePong(regionID)
			}
		})
		derphttp.HookWebSocketAuthHeaders.Set(func(ctx context.Context, regionID int, wsURL string) (http.Header, error) {
			cur := activeCFTailnet.Load()
			if cur == nil {
				return nil, nil
			}
			cur.mu.Lock()
			tp := cur.tokenProv
			cur.mu.Unlock()
			if tp == nil {
				return nil, nil
			}
			return tp.AuthHeaders(ctx, regionID, wsURL)
		})
	})
}

// ControlClientGetter returns a `tsnet.Server.ControlClientGetter` override
// ONLY when in `cf_canary_guarded` or `cf_primary` with full control credentials.
// In `legacy_only` or `cf_shadow`, it returns nil so legacy Headscale runs unchanged.
func (r *cfTailnetRuntime) ControlClientGetter(httpClient *http.Client) func(controlclient.Options) (controlclient.Client, error) {
	if r == nil || r.edge == nil || r.verifier == nil {
		return nil
	}
	mode := r.watchdog.Mode()
	if mode != controlws.ModeCFCanaryGuarded && mode != controlws.ModeCFPrimary {
		return nil
	}
	return func(opts controlclient.Options) (controlclient.Client, error) {
		// Re-check watchdog mode in case rollback occurred before reconnect.
		curMode := r.watchdog.Mode()
		if curMode != controlws.ModeCFCanaryGuarded && curMode != controlws.ModeCFPrimary {
			return controlclient.New(opts)
		}
		edgeCopy := *r.edge
		if httpClient != nil {
			edgeCopy.HTTPClient = httpClient
		}
		nodePriv := opts.Persist.PrivateNodeKey
		if nodePriv.IsZero() {
			nodePriv = key.NewNode()
		}
		cc, err := controlws.NewControlClient(opts, controlws.ControlClientConfig{
			Edge:              &edgeCopy,
			Verifier:          r.verifier,
			Telemetry:         r.telemetry,
			KeepaliveInterval: r.keepalive,
			NodePrivate:       nodePriv,
			DiscoPublic:       opts.DiscoPublicKey,
		})
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		r.tokenProv = controlws.NewDerpTokenProvider(&edgeCopy, cc.NodePublic(), 5*time.Minute)
		r.mu.Unlock()
		return cc, nil
	}
}

func (r *cfTailnetRuntime) resolveRegionWS(regionID int) (string, bool) {
	mode := r.watchdog.Mode()
	if mode != controlws.ModeCFCanaryGuarded && mode != controlws.ModeCFPrimary {
		return "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	wsURL, ok := r.regions[regionID]
	if !ok {
		return "", false
	}
	if until, shed := r.shedUntil[regionID]; shed && r.nowFn().Before(until) {
		return "", false
	}
	return wsURL, true
}

func (r *cfTailnetRuntime) onQuotaShed4029(regionID int) {
	r.mu.Lock()
	r.shedUntil[regionID] = r.nowFn().Add(r.shedCooldown)
	r.mu.Unlock()
	r.telemetry.RecordQuotaShed4029(regionID)
}

func (r *cfTailnetRuntime) ObserveHealth(sample controlws.HealthSample) (bool, *controlws.RollbackReceipt) {
	if r == nil {
		return false, nil
	}
	return r.watchdog.Observe(sample)
}

func (r *cfTailnetRuntime) Mode() controlws.RolloutMode {
	if r == nil {
		return controlws.ModeLegacyOnly
	}
	return r.watchdog.Mode()
}

func (r *cfTailnetRuntime) Telemetry() *controlws.TelemetryRecorder {
	if r == nil {
		return nil
	}
	return r.telemetry
}
