package tiersticky

import (
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/extension/stormbird/tcpinfo"
	"github.com/sagernet/sing-box/extension/stormbird/telemetry"
)

const (
	defaultRollupInterval    = 60 * time.Second
	defaultSampleRate        = 0.05
	defaultSlowTTFBThreshold = 800 * time.Millisecond
	defaultElephantBytes     = 1024 * 1024 // 1 MiB
	maxRollupSamples         = 512
)

type leafRollup struct {
	flowsOK        uint64
	flowsErr       uint64
	warmMuxHits    uint64
	coldDials      uint64
	elephantFlows  uint64
	bytesRx        int64
	bytesTx        int64
	tcpInfoAvail   uint64
	tcpInfoUnavail uint64
	tcpRetransSum  uint64
	tcpLostSum     uint64
	tcpOOOSum      uint64
	ttfbMs         []float64
	deliveryKbps   []float64
	tcpRTTMs       []float64
}

type telemetryCollector struct {
	dir            string
	policy         telemetry.Policy
	otlp           *telemetry.OTLPOptions
	store          atomic.Pointer[telemetry.Store]
	groupTag       string
	rollupInterval time.Duration
	sampleRate     float64
	slowTTFB       time.Duration
	elephantBytes  int64

	mu                      sync.Mutex
	leaves                  map[string]*leafRollup
	stickyHits              uint64
	stickySpillsConcurrency uint64
	stickySpillsDegraded    uint64
	stickyMisses            uint64
}

// newTelemetryCollector validates and resolves telemetry configuration without
// touching disk. Call Start() during StartStateStarted to open the writer.
func newTelemetryCollector(ctx context.Context, groupTag string, opts TelemetryOptions) (*telemetryCollector, error) {
	if opts.OTLP != nil {
		if opts.Dir == "" {
			return nil, errors.New("telemetry otlp requires dir")
		}
		if err := telemetry.ValidateOTLP(*opts.OTLP, opts.MaxBytes); err != nil {
			return nil, err
		}
	}
	if opts.Dir == "" {
		return nil, nil
	}
	resolvedDir, err := telemetry.ResolveDir(ctx, opts.Dir)
	if err != nil {
		return nil, err
	}
	pol := telemetry.Policy{
		RetainSeconds:    uint64(time.Duration(opts.Retain).Seconds()),
		RotateSeconds:    uint64(time.Duration(opts.RotateInterval).Seconds()),
		SegmentBytes:     opts.SegmentBytes,
		MaxBytes:         opts.MaxBytes,
		ZstdLevel:        opts.ZstdLevel,
		MaxBytesPerSec:   opts.MaxBytesPerSec,
		MaxRecordsPerSec: opts.MaxRecordsPerSec,
	}
	if err := telemetry.ValidatePolicy(pol); err != nil {
		return nil, err
	}
	rollupInt := orDefaultDuration(time.Duration(opts.RollupInterval), defaultRollupInterval)
	sampleRate := opts.SampleRate
	if sampleRate <= 0 {
		sampleRate = defaultSampleRate
	}
	if sampleRate > 1.0 {
		sampleRate = 1.0
	}
	slowTTFB := orDefaultDuration(time.Duration(opts.SlowTTFBThreshold), defaultSlowTTFBThreshold)
	elephant := opts.ElephantBytes
	if elephant <= 0 {
		elephant = defaultElephantBytes
	}
	return &telemetryCollector{
		dir:            resolvedDir,
		policy:         pol,
		otlp:           opts.OTLP,
		groupTag:       groupTag,
		rollupInterval: rollupInt,
		sampleRate:     sampleRate,
		slowTTFB:       slowTTFB,
		elephantBytes:  elephant,
		leaves:         make(map[string]*leafRollup),
	}, nil
}

func (tc *telemetryCollector) Start() error {
	if tc == nil || tc.store.Load() != nil {
		return nil
	}
	store, err := telemetry.OpenConfigured(tc.dir, tc.policy, tc.otlp)
	if err != nil {
		return err
	}
	tc.store.Store(store)
	return nil
}

func (tc *telemetryCollector) leafLocked(tag string) *leafRollup {
	lr := tc.leaves[tag]
	if lr == nil {
		lr = &leafRollup{}
		tc.leaves[tag] = lr
	}
	return lr
}

func (tc *telemetryCollector) recordStickyOutcome(outcome string) {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	switch outcome {
	case "hit":
		tc.stickyHits++
	case "spill_concurrency":
		tc.stickySpillsConcurrency++
	case "spill_degraded":
		tc.stickySpillsDegraded++
	default:
		tc.stickyMisses++
	}
	tc.mu.Unlock()
}

type flowTelemetry struct {
	leaf           *leafState
	network        string
	destHost       string
	dialDur        time.Duration
	warmMux        bool
	ttfb           time.Duration
	duration       time.Duration
	bytesRx        int64
	bytesTx        int64
	hedged         bool
	hedgeWon       bool
	errStage       string
	errMsg         string
	tcpSnap        tcpinfo.Snapshot
	activeCarriers int
}

func (tc *telemetryCollector) recordFlow(ft flowTelemetry) {
	if tc == nil || ft.leaf == nil {
		return
	}
	store := tc.store.Load()
	if store == nil {
		return
	}
	isErr := ft.errStage != ""
	isElephant := ft.bytesRx >= tc.elephantBytes || ft.bytesTx >= tc.elephantBytes
	isSlow := ft.ttfb >= tc.slowTTFB || ft.dialDur >= tc.slowTTFB

	var deliveryKbps float64
	if ft.tcpSnap.Valid && ft.tcpSnap.DeliveryRateBps > 0 {
		deliveryKbps = float64(ft.tcpSnap.DeliveryRateBps) / 1000.0
	} else if ft.bytesRx >= minThroughputSampleBytes && ft.duration > 50*time.Millisecond {
		deliveryKbps = (float64(ft.bytesRx) * 8.0 / ft.duration.Seconds()) / 1000.0
	}

	tc.mu.Lock()
	lr := tc.leafLocked(ft.leaf.tag)
	if isErr {
		lr.flowsErr++
	} else {
		lr.flowsOK++
	}
	if ft.warmMux {
		lr.warmMuxHits++
	} else {
		lr.coldDials++
	}
	if isElephant {
		lr.elephantFlows++
	}
	lr.bytesRx += ft.bytesRx
	lr.bytesTx += ft.bytesTx
	if ft.ttfb > 0 && len(lr.ttfbMs) < maxRollupSamples {
		lr.ttfbMs = append(lr.ttfbMs, float64(ft.ttfb.Milliseconds()))
	}
	if deliveryKbps > 0 && len(lr.deliveryKbps) < maxRollupSamples {
		lr.deliveryKbps = append(lr.deliveryKbps, math.Round(deliveryKbps*10)/10)
	}
	if ft.tcpSnap.Valid {
		lr.tcpInfoAvail++
		lr.tcpRetransSum += uint64(ft.tcpSnap.Retransmits)
		lr.tcpLostSum += uint64(ft.tcpSnap.Lost)
		lr.tcpOOOSum += uint64(ft.tcpSnap.RcvOOOPack)
		if ft.tcpSnap.RTT > 0 && len(lr.tcpRTTMs) < maxRollupSamples {
			lr.tcpRTTMs = append(lr.tcpRTTMs, float64(ft.tcpSnap.RTT.Milliseconds()))
		}
	} else {
		lr.tcpInfoUnavail++
	}
	tc.mu.Unlock()

	// Always log interesting/anomalous flows (errors, slow TTFB, elephant >=1MiB,
	// hedged flows); sample normal fast small flows at sampleRate.
	if !isErr && !isSlow && !isElephant && !ft.hedged && rand.Float64() >= tc.sampleRate {
		return
	}
	level := "info"
	if isErr {
		level = "warning"
	}
	fields := map[string]any{
		"group":           tc.groupTag,
		"leaf":            ft.leaf.tag,
		"tier":            ft.leaf.tier,
		"entry_domain":    ft.leaf.domains.Entry,
		"exit_domain":     ft.leaf.domains.Exit,
		"carrier":         ft.leaf.domains.Carrier,
		"network":         ft.network,
		"dest_host":       ft.destHost,
		"dial_ms":         math.Round(float64(ft.dialDur.Microseconds())/100.0) / 10.0,
		"warm_mux":        ft.warmMux,
		"ttfb_ms":         ft.ttfb.Milliseconds(),
		"duration_ms":     ft.duration.Milliseconds(),
		"bytes_rx":        ft.bytesRx,
		"bytes_tx":        ft.bytesTx,
		"elephant":        isElephant,
		"hedged":          ft.hedged,
		"hedge_won":       ft.hedgeWon,
		"delivery_kbps":   math.Round(deliveryKbps*10) / 10,
		"active_carriers": ft.activeCarriers,
	}
	if ft.tcpSnap.Valid {
		fields["tcp_rtt_ms"] = ft.tcpSnap.RTT.Milliseconds()
		fields["tcp_lost"] = ft.tcpSnap.Lost
		fields["tcp_retrans"] = ft.tcpSnap.Retransmits
		fields["tcp_ooo"] = ft.tcpSnap.RcvOOOPack
	}
	if ft.errStage != "" {
		fields["err_stage"] = ft.errStage
		fields["err"] = ft.errMsg
	}
	store.Emit(telemetry.Record{
		Level:   level,
		Service: "sing-box.tier_sticky",
		Code:    "flow_sample",
		Msg:     "flow completed",
		Fields:  fields,
	})
}

func (tc *telemetryCollector) recordDecision(rec DecisionRecord, snap GroupSnapshot) {
	if tc == nil {
		return
	}
	store := tc.store.Load()
	if store == nil {
		return
	}
	level := "info"
	if rec.Reason == "common_mode_carrier_freeze" || rec.Reason == "entry_dial_failure" {
		level = "warning"
	}
	store.Emit(telemetry.Record{
		TsMs:    uint64(rec.At.UnixMilli()),
		Level:   level,
		Service: "sing-box.tier_sticky",
		Code:    "failover_decision",
		Msg:     rec.Reason,
		Fields: map[string]any{
			"group":              tc.groupTag,
			"network":            rec.Network,
			"previous":           rec.Previous,
			"selected":           rec.Selected,
			"reason":             rec.Reason,
			"switched":           rec.Switched,
			"common_mode_frozen": snap.CommonModeFrozen,
			"leaves":             snap.Leaves,
		},
	})
}

func (tc *telemetryCollector) recordExitPinnedUnavailable(requiredExit, network string, ejectedCount int) {
	if tc == nil {
		return
	}
	store := tc.store.Load()
	if store == nil {
		return
	}
	store.Emit(telemetry.Record{
		Level:   "warning",
		Service: "sing-box.tier_sticky",
		Code:    "exit_pinned_unavailable",
		Msg:     "exit-pinned leaves unavailable; failing closed",
		Fields: map[string]any{
			"group":         tc.groupTag,
			"required_exit": requiredExit,
			"network":       network,
			"ejected_count": ejectedCount,
		},
	})
}

func (tc *telemetryCollector) stats() (*telemetry.StoreStats, string) {
	if tc == nil {
		return nil, ""
	}
	store := tc.store.Load()
	if store == nil {
		return nil, ""
	}
	s := store.Stats()
	return &s, filepath.Base(tc.dir)
}

func (tc *telemetryCollector) recordProbe(ls *leafState, owner, scope string, dur time.Duration, err error) {
	if tc == nil || ls == nil {
		return
	}
	store := tc.store.Load()
	if store == nil {
		return
	}
	level := "info"
	errStr := ""
	if err != nil {
		level = "warning"
		errStr = err.Error()
	}
	store.Emit(telemetry.Record{
		Level:   level,
		Service: "sing-box.tier_sticky",
		Code:    "probe_result",
		Msg:     "probe completed",
		Fields: map[string]any{
			"group":       tc.groupTag,
			"owner":       owner,
			"probe_scope": scope,
			"leaf":        ls.tag,
			"tier":        ls.tier,
			"entry":       ls.domains.Entry,
			"exit":        ls.domains.Exit,
			"ok":          err == nil,
			"rtt_ms":      dur.Milliseconds(),
			"err":         errStr,
		},
	})
}

func (tc *telemetryCollector) emitRollup(snap GroupSnapshot) {
	if tc == nil {
		return
	}
	store := tc.store.Load()
	if store == nil {
		return
	}
	tc.mu.Lock()
	leaves := tc.leaves
	tc.leaves = make(map[string]*leafRollup, len(leaves))
	stickyHits := tc.stickyHits
	stickySpillsConc := tc.stickySpillsConcurrency
	stickySpillsDeg := tc.stickySpillsDegraded
	stickyMisses := tc.stickyMisses
	tc.stickyHits = 0
	tc.stickySpillsConcurrency = 0
	tc.stickySpillsDegraded = 0
	tc.stickyMisses = 0
	tc.mu.Unlock()

	nowMs := uint64(time.Now().UnixMilli())
	for _, ls := range snap.Leaves {
		lr := leaves[ls.Tag]
		if lr == nil && ls.Inflight == 0 && !ls.ActiveTCP && ls.EjectedUntil == nil {
			continue
		}
		if lr == nil {
			lr = &leafRollup{}
		}
		totalDials := lr.warmMuxHits + lr.coldDials
		warmRatio := 0.0
		if totalDials > 0 {
			warmRatio = math.Round(float64(lr.warmMuxHits)/float64(totalDials)*1000) / 1000
		}
		fields := map[string]any{
			"group":                     tc.groupTag,
			"leaf":                      ls.Tag,
			"tier":                      ls.Tier,
			"entry_domain":              ls.EntryDomain,
			"exit_domain":               ls.ExitDomain,
			"carrier":                   ls.CarrierDomain,
			"active_tcp":                ls.ActiveTCP,
			"active_udp":                ls.ActiveUDP,
			"ejected":                   ls.EjectedUntil != nil,
			"score":                     math.Round(ls.Score*10) / 10,
			"ewma_ms":                   math.Round(ls.EWMAMillis*10) / 10,
			"flows_ok":                  lr.flowsOK,
			"flows_err":                 lr.flowsErr,
			"warm_mux_hits":             lr.warmMuxHits,
			"cold_dials":                lr.coldDials,
			"warm_hit_ratio":            warmRatio,
			"elephant_flows":            lr.elephantFlows,
			"bytes_rx":                  lr.bytesRx,
			"bytes_tx":                  lr.bytesTx,
			"ttfb_p50_ms":               percentile(lr.ttfbMs, 0.50),
			"ttfb_p90_ms":               percentile(lr.ttfbMs, 0.90),
			"delivery_kbps_p50":         percentile(lr.deliveryKbps, 0.50),
			"active_carriers":           ls.ActiveCarriers,
			"tcpinfo_available":         lr.tcpInfoAvail,
			"tcpinfo_unavailable":       lr.tcpInfoUnavail,
			"tcp_rtt_p50_ms":            percentile(lr.tcpRTTMs, 0.50),
			"tcp_retrans_sum":           lr.tcpRetransSum,
			"tcp_lost_sum":              lr.tcpLostSum,
			"tcp_ooo_sum":               lr.tcpOOOSum,
			"sticky_hits":               stickyHits,
			"sticky_spills":             stickySpillsConc + stickySpillsDeg,
			"sticky_spills_concurrency": stickySpillsConc,
			"sticky_spills_degraded":    stickySpillsDeg,
			"sticky_misses":             stickyMisses,
			"hedge_attempts":            snap.HedgeAttempts,
			"hedge_wins":                snap.HedgeWins,
			"common_mode_frozen":        snap.CommonModeFrozen,
			"exit_pinned_unavailable":   snap.ExitPinnedUnavailable,
			"resolved_ip_overlaps":      snap.ResolvedIPOverlaps,
			"dropped_records":           store.Dropped(),
		}
		store.Emit(telemetry.Record{
			TsMs:    nowMs,
			Level:   "info",
			Service: "sing-box.tier_sticky",
			Code:    "metric_rollup",
			Msg:     "leaf rollup",
			Fields:  fields,
		})
	}
}

func (tc *telemetryCollector) Close(snap GroupSnapshot) error {
	if tc == nil {
		return nil
	}
	store := tc.store.Load()
	if store == nil {
		return nil
	}
	tc.emitRollup(snap)
	return store.Close()
}

func percentile(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := slices.Clone(vals)
	slices.Sort(cp)
	idx := int(math.Ceil(p*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return math.Round(cp[idx]*10) / 10
}
