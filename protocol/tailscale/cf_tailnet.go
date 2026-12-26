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

const (
	defaultCFQuotaShedCooldown   = 15 * time.Minute
	defaultCFWatchdogProbePeriod = 30 * time.Second
	defaultCFRemoteProbeInterval = 5 * time.Minute
	maxCFQuotaShedCooldown       = 24 * time.Hour
)

var (
	cfHooksRegisterOnce sync.Once
	activeCFTailnet     atomic.Pointer[cfTailnetRuntime]
)

// cfTailnetRuntime manages opt-in Cloudflare stormbird-tailnet control-plane
// WebSocket bridging, DERP WebSocket routing, Edge-minted admission tokens,
// 4029/429 shed cooldowns, migration watchdog auto-rollback, and local
// Clio/Prometheus observability without disturbing legacy Headscale/DERP paths.
type cfTailnetRuntime struct {
	recovery          *cfRecovery
	mu                sync.Mutex
	controlURL        string
	deviceCertPath    string
	regions           map[int]string
	peerRegions       map[string][]int
	home              *cfHome
	shedUntil         map[int]time.Time
	shedEvents        []time.Time
	shedCooldown      time.Duration
	maxQuotaSheds     int
	maxDerpProbeRTTMs int64
	watchdog          *controlws.MigrationWatchdog
	telemetry         *controlws.TelemetryRecorder
	edge              *controlws.EdgeClient
	verifier          *controlws.ClientVerifier
	keepalive         time.Duration
	keepaliveTimeout  time.Duration
	probeInterval     time.Duration
	remoteProbePeriod time.Duration
	lastRemoteProbeAt time.Time
	lastRemoteProbeOK bool
	lastRemoteRTTMs   int64
	httpClient        *http.Client
	tokenProv         *controlws.DerpTokenProvider
	guarded           *controlws.GuardedControlClient
	fallbackFactory   func(controlclient.Options) (controlclient.Client, error)
	watchdogCancel    context.CancelFunc
	watchdogDone      chan struct{}
	nowFn             func() time.Time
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

	if opts.Recovery != nil && mode != controlws.ModeCFPrimary {
		return nil, fmt.Errorf("cf_tailnet.recovery requires cf_primary mode")
	}
	regions := make(map[int]string, len(opts.CFDerpRegions))
	for _, r := range opts.CFDerpRegions {
		if r.RegionID <= 0 || r.WSURL == "" {
			return nil, fmt.Errorf("invalid cf_derp_regions entry: region_id=%d ws_url=%q", r.RegionID, r.WSURL)
		}
		regions[r.RegionID] = r.WSURL
	}

	if err := validatePeerRegions(opts, regions); err != nil {
		return nil, err
	}
	cooldown := defaultCFQuotaShedCooldown
	if opts.QuotaShedCooldownSecs > 0 {
		cooldown = time.Duration(opts.QuotaShedCooldownSecs) * time.Second
	}

	probeInterval := defaultCFWatchdogProbePeriod
	remoteProbePeriod := defaultCFRemoteProbeInterval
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
		if opts.Watchdog.ProbeIntervalSecs > 0 {
			probeInterval = time.Duration(opts.Watchdog.ProbeIntervalSecs) * time.Second
		}
		if opts.Watchdog.RemoteProbeIntervalSecs > 0 {
			remoteProbePeriod = time.Duration(opts.Watchdog.RemoteProbeIntervalSecs) * time.Second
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

	recovery, err := newCFRecovery(opts, edge)
	if err != nil {
		return nil, fmt.Errorf("cf_tailnet.recovery: %w", err)
	}
	keepalive := controlws.DefaultControlKeepaliveInterval
	if opts.KeepaliveIntervalSecs > 0 {
		keepalive = time.Duration(opts.KeepaliveIntervalSecs) * time.Second
	}
	var keepaliveTimeout time.Duration
	if opts.KeepaliveTimeoutSecs > 0 {
		keepaliveTimeout = time.Duration(opts.KeepaliveTimeoutSecs) * time.Second
	}

	return &cfTailnetRuntime{
		recovery:          recovery,
		controlURL:        opts.ControlURL,
		deviceCertPath:    opts.DeviceCertPath,
		regions:           regions,
		peerRegions:       opts.PeerDERPRegions,
		home:              newCFHome(opts.HomeDERPRegions),
		shedUntil:         make(map[int]time.Time),
		shedCooldown:      cooldown,
		maxQuotaSheds:     wdCfg.MaxQuotaShedsPerWindow,
		maxDerpProbeRTTMs: wdCfg.MaxDerpProbeRTTMs,
		watchdog:          wd,
		telemetry:         tel,
		edge:              edge,
		verifier:          verifier,
		keepalive:         keepalive,
		keepaliveTimeout:  keepaliveTimeout,
		probeInterval:     probeInterval,
		remoteProbePeriod: remoteProbePeriod,
		lastRemoteProbeOK: true,
		nowFn:             time.Now,
	}, nil
}

func loadCFControlIdentity(opts *option.TailscaleCFTailnetOptions) (*controlws.EdgeClient, *controlws.ClientVerifier, error) {
	if strings.TrimSpace(opts.MonotonicStorePath) == "" {
		return nil, nil, fmt.Errorf("monotonic_store_path is required when CF control identity is configured")
	}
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
				cur.onQuotaShed(regionID, 0)
			}
		})
		derphttp.HookQuotaShedRetryAfter.Set(func(regionID int, retryAfter time.Duration) {
			if cur := activeCFTailnet.Load(); cur != nil {
				cur.onQuotaShed(regionID, retryAfter)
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
	if r == nil {
		return nil
	}
	// Persist the endpoint's configured HTTP transport even for DERP-only canaries
	// so watchdog probes honor outbound detour, custom roots, and NTP clock.
	r.mu.Lock()
	r.httpClient = httpClient
	r.mu.Unlock()
	if r.edge == nil || r.verifier == nil {
		return nil
	}
	mode := r.watchdog.Mode()
	if mode != controlws.ModeCFCanaryGuarded && mode != controlws.ModeCFPrimary {
		return nil
	}
	return func(opts controlclient.Options) (controlclient.Client, error) {
		newLegacy := func() (controlclient.Client, error) {
			if r.fallbackFactory != nil {
				return r.fallbackFactory(opts)
			}
			return controlclient.New(opts)
		}
		// Re-check watchdog mode in case rollback occurred before reconnect.
		curMode := r.watchdog.Mode()
		if curMode != controlws.ModeCFCanaryGuarded && curMode != controlws.ModeCFPrimary {
			return newLegacy()
		}
		edgeCopy := r.edge.Clone(httpClient)
		nodePriv := opts.Persist.PrivateNodeKey
		if r.recovery != nil && r.recovery.nodePrivate != nil {
			nodePriv = r.recovery.nodePrivate()
		}
		if nodePriv.IsZero() {
			nodePriv = key.NewNode()
		}
		ccCfg := controlws.ControlClientConfig{
			Edge:              edgeCopy,
			Verifier:          r.verifier,
			Telemetry:         r.telemetry,
			KeepaliveInterval: r.keepalive,
			KeepaliveTimeout:  r.keepaliveTimeout,
			DeviceCertPath:    r.deviceCertPath,
			NodePrivate:       nodePriv,
			DiscoPublic:       opts.DiscoPublicKey,
		}
		if curMode == controlws.ModeCFCanaryGuarded {
			guarded, err := controlws.NewGuardedControlClient(opts, ccCfg, r.fallbackFactory)
			if err != nil {
				return nil, err
			}
			r.mu.Lock()
			if r.watchdog.Mode() != controlws.ModeCFCanaryGuarded {
				r.mu.Unlock()
				guarded.Shutdown()
				return newLegacy()
			}
			r.guarded = guarded
			r.tokenProv = controlws.NewDerpTokenProvider(edgeCopy, guarded.NodePublic(), 5*time.Minute)
			r.mu.Unlock()
			return guarded, nil
		}
		if r.recovery != nil {
			ccCfg.Recovery = &r.recovery.config
		}
		// LocalBackend holds its mutex while constructing the client. Its
		// lazy Noise machine-key callback takes that same lock. CF primary
		// authenticates with Edge credentials and uses no Noise control key.
		// Keep the original options intact for the legacy fallback.
		primaryOpts := opts
		primaryOpts.GetMachinePrivateKey = nil
		cc, err := controlws.NewControlClient(primaryOpts, ccCfg)
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		if r.watchdog.Mode() != controlws.ModeCFPrimary {
			r.mu.Unlock()
			cc.Shutdown()
			return newLegacy()
		}
		if r.recovery != nil {
			r.recovery.client.Store(cc)
		}
		r.tokenProv = controlws.NewDerpTokenProvider(edgeCopy, cc.NodePublic(), 5*time.Minute)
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
	if ok && r.home != nil {
		r.home.dial(regionID)
	}
	if !ok {
		return "", false
	}
	if until, shed := r.shedUntil[regionID]; shed && r.nowFn().Before(until) {
		return "", false
	}
	return wsURL, true
}

func (r *cfTailnetRuntime) onQuotaShed4029(regionID int) {
	r.onQuotaShed(regionID, 0)
}

func (r *cfTailnetRuntime) onQuotaShed(regionID int, retryAfter time.Duration) {
	now := r.nowFn()
	r.mu.Lock()
	cooldown := r.shedCooldown
	if retryAfter > cooldown {
		cooldown = retryAfter
	}
	if cooldown > maxCFQuotaShedCooldown {
		cooldown = maxCFQuotaShedCooldown
	}
	if until := now.Add(cooldown); until.After(r.shedUntil[regionID]) {
		r.shedUntil[regionID] = until
	}
	cutoff := now.Add(-r.shedCooldown)
	kept := r.shedEvents[:0]
	for _, ts := range r.shedEvents {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	maxKeep := 64
	if r.maxQuotaSheds > maxKeep {
		maxKeep = r.maxQuotaSheds
	}
	if len(kept) > maxKeep {
		kept = append([]time.Time(nil), kept[len(kept)-maxKeep:]...)
	}
	r.shedEvents = kept
	r.mu.Unlock()
	r.telemetry.RecordQuotaShed4029(regionID)
}

func (r *cfTailnetRuntime) recentQuotaShedCount(now time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	cutoff := now.Add(-r.shedCooldown)
	count := 0
	for _, ts := range r.shedEvents {
		if !ts.Before(cutoff) {
			count++
		}
	}
	return count
}

func (r *cfTailnetRuntime) triggerControlFallback() error {
	r.mu.Lock()
	guarded := r.guarded
	r.tokenProv = nil
	r.mu.Unlock()
	if guarded != nil {
		return guarded.FallbackToLegacy()
	}
	return nil
}

// StartWatchdog launches the periodic runtime health-observation loop ONLY in
// `cf_canary_guarded` mode. When consecutive failures breach configured limits,
// it atomically rolls back to `legacy_only`, switches the active control plane
// back to Headscale via GuardedControlClient.FallbackToLegacy (retrying if the
// legacy dial factory fails transiently), and disables CF DERP WebSocket routing.
func (r *cfTailnetRuntime) StartWatchdog(ctx context.Context, onRollback func(*controlws.RollbackReceipt, error)) {
	if r == nil || r.watchdog.Mode() != controlws.ModeCFCanaryGuarded {
		return
	}
	for {
		r.mu.Lock()
		if r.watchdogDone != nil {
			// If a previous worker is still shutting down (canceled), wait for it
			// to exit before launching a new generation; if it is still active,
			// treat StartWatchdog as idempotent.
			if r.watchdogCancel != nil {
				r.mu.Unlock()
				return
			}
			prevDone := r.watchdogDone
			r.mu.Unlock()
			<-prevDone
			continue
		}
		if r.watchdog.Mode() != controlws.ModeCFCanaryGuarded {
			r.mu.Unlock()
			return
		}
		wdCtx, wdCancel := context.WithCancel(ctx)
		done := make(chan struct{})
		r.watchdogCancel = wdCancel
		r.watchdogDone = done
		interval := r.probeInterval
		r.mu.Unlock()

		if interval <= 0 {
			interval = defaultCFWatchdogProbePeriod
		}

		go func() {
			defer func() {
				wdCancel()
				r.mu.Lock()
				if r.watchdogDone == done {
					r.watchdogCancel = nil
					r.watchdogDone = nil
				}
				r.mu.Unlock()
				close(done)
			}()
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			var pendingReceipt *controlws.RollbackReceipt
			var needFallbackRetry bool
			for {
				select {
				case <-wdCtx.Done():
					return
				case <-ticker.C:
					if pendingReceipt != nil {
						receiptErr := r.watchdog.RetryPendingReceipt()
						var fallbackErr error
						if needFallbackRetry {
							fallbackErr = r.triggerControlFallback()
							if fallbackErr == nil {
								needFallbackRetry = false
							}
							if onRollback != nil {
								onRollback(pendingReceipt, fallbackErr)
							}
						}
						if !needFallbackRetry && receiptErr == nil {
							return
						}
						continue
					}
					if r.watchdog.Mode() != controlws.ModeCFCanaryGuarded {
						return
					}
					sample := r.collectHealthSample(wdCtx)
					// Never mistake endpoint shutdown cancellation for a CF probe failure.
					if wdCtx.Err() != nil {
						return
					}
					rolledBack, rec, fallbackErr := r.observeHealthWithFallback(sample)
					if rolledBack {
						if onRollback != nil {
							onRollback(rec, fallbackErr)
						}
						receiptErr := r.watchdog.RetryPendingReceipt()
						if fallbackErr == nil && receiptErr == nil {
							return
						}
						pendingReceipt = rec
						needFallbackRetry = fallbackErr != nil
					}
				}
			}
		}()
		return
	}
}

// StopWatchdog cleanly stops the runtime watchdog loop and waits until the
// worker goroutine has exited (safe to call concurrently and idempotently).
func (r *cfTailnetRuntime) StopWatchdog() {
	if r == nil {
		return
	}
	r.mu.Lock()
	cancel := r.watchdogCancel
	done := r.watchdogDone
	// Clear cancel so a concurrent StartWatchdog knows this generation is
	// draining, while retaining watchdogDone until the worker closes it.
	r.watchdogCancel = nil
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (r *cfTailnetRuntime) collectHealthSample(ctx context.Context) controlws.HealthSample {
	now := r.nowFn()
	r.mu.Lock()
	guarded := r.guarded
	httpClient := r.httpClient
	controlURL := r.controlURL
	remotePeriod := r.remoteProbePeriod
	if r.probeInterval > 0 && r.probeInterval < 5*time.Second && remotePeriod == defaultCFRemoteProbeInterval {
		// Honor short test probeInterval overrides automatically.
		remotePeriod = r.probeInterval
	}
	lastRemoteAt := r.lastRemoteProbeAt
	lastRemoteOK := r.lastRemoteProbeOK
	lastRemoteRTT := r.lastRemoteRTTMs
	r.mu.Unlock()

	controlConnected := true
	lkgStatus := controlws.LkgActive
	if r.edge != nil && r.verifier != nil {
		controlConnected = guarded != nil && guarded.Connected()
		lkgStatus = r.verifier.LkgStatus(uint64(now.UnixMilli()), now)
	}
	recentSheds := r.recentQuotaShedCount(now)

	// Keep local control/LKG checks frequent (0 CF requests) while pacing
	// remote Edge /derp/latency-check to >= 5 min when healthy (or immediately
	// if local health already looks degraded or the last remote probe failed).
	derpProbeOK := lastRemoteOK
	derpProbeRTTMs := lastRemoteRTT
	needRemoteProbe := controlURL != "" && (lastRemoteAt.IsZero() ||
		now.Sub(lastRemoteAt) >= remotePeriod ||
		!lastRemoteOK ||
		(r.maxDerpProbeRTTMs > 0 && lastRemoteRTT > r.maxDerpProbeRTTMs) ||
		!controlConnected ||
		lkgStatus != controlws.LkgActive ||
		recentSheds > 0)
	if needRemoteProbe {
		probeCtx, probeCancel := context.WithTimeout(ctx, 5*time.Second)
		probeClient := &controlws.EdgeClient{
			BaseURL:    controlURL,
			HTTPClient: httpClient,
		}
		rtt, err := probeClient.LatencyCheck(probeCtx)
		probeCancel()
		if err != nil {
			derpProbeOK = false
			derpProbeRTTMs = 0
		} else {
			derpProbeOK = true
			derpProbeRTTMs = rtt.Milliseconds()
		}
		r.mu.Lock()
		r.lastRemoteProbeAt = now
		r.lastRemoteProbeOK = derpProbeOK
		r.lastRemoteRTTMs = derpProbeRTTMs
		r.mu.Unlock()
	}

	return controlws.HealthSample{
		At:                 now,
		ControlConnected:   controlConnected,
		LkgStatus:          lkgStatus,
		DerpProbeOK:        derpProbeOK,
		DerpProbeRTTMs:     derpProbeRTTMs,
		QuotaShed4029Count: recentSheds,
	}
}

func (r *cfTailnetRuntime) observeHealthWithFallback(sample controlws.HealthSample) (bool, *controlws.RollbackReceipt, error) {
	if r == nil {
		return false, nil, nil
	}
	rolledBack, rec := r.watchdog.Observe(sample)
	if !rolledBack {
		return false, nil, nil
	}
	return true, rec, r.triggerControlFallback()
}

func (r *cfTailnetRuntime) ObserveHealth(sample controlws.HealthSample) (bool, *controlws.RollbackReceipt) {
	rolledBack, rec, _ := r.observeHealthWithFallback(sample)
	return rolledBack, rec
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
