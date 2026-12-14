//go:build with_gvisor

package tailscale

import (
	"fmt"
	"sync"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/tailcfg"
)

const defaultCFQuotaShedCooldown = 15 * time.Minute

// cfTailnetRuntime manages opt-in Cloudflare stormbird-tailnet DERP WebSocket
// routing, 4029 shed cooldowns, migration watchdog auto-rollback, and local
// Clio/Prometheus observability without disturbing legacy Headscale/DERP paths.
type cfTailnetRuntime struct {
	mu           sync.Mutex
	regions      map[int]string
	shedUntil    map[int]time.Time
	shedCooldown time.Duration
	watchdog     *controlws.MigrationWatchdog
	telemetry    *controlws.TelemetryRecorder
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

	return &cfTailnetRuntime{
		regions:      regions,
		shedUntil:    make(map[int]time.Time),
		shedCooldown: cooldown,
		watchdog:     wd,
		telemetry:    tel,
		nowFn:        time.Now,
	}, nil
}

// InstallHooks activates per-region WebSocket routing ONLY when the current
// watchdog mode is cf_canary_guarded or cf_primary. When legacy_only or
// rolled back, every region falls back to unmodified legacy TCP+TLS DERP.
func (r *cfTailnetRuntime) InstallHooks() {
	if r == nil || r.watchdog.Mode() == controlws.ModeLegacyOnly {
		return
	}
	derphttp.HookWebSocketRegionPolicy.Set(func(regionID int, _ *tailcfg.DERPNode, _ string) (string, bool) {
		return r.resolveRegionWS(regionID)
	})
	derphttp.HookQuotaShed4029.Set(func(regionID int) {
		r.onQuotaShed4029(regionID)
	})
	derphttp.HookWebSocketKeepalivePong.Set(func(regionID int) {
		r.telemetry.RecordWSKeepalivePong(regionID)
	})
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
