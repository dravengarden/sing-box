package tiersticky

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/mux"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/extension/stormbird/tcpinfo"
	"github.com/sagernet/sing-box/extension/stormbird/telemetry"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	defaultProbeURL            = "https://www.gstatic.com/generate_204"
	defaultProbeInterval       = 30 * time.Second
	defaultFullRankInterval    = 90 * time.Second
	defaultProbeTimeout        = 3 * time.Second
	defaultIdleTimeout         = 10 * time.Minute
	defaultEWMAAlpha           = 0.30
	defaultTierPenalty         = 1.40
	defaultSwitchThreshold     = 0.30
	defaultQualityWindow       = 3
	defaultFailureLimit        = 2
	defaultFailureWindow       = 30 * time.Second
	defaultBaseEjection        = 30 * time.Second
	defaultMaxEjection         = 10 * time.Minute
	defaultCooldown            = 2 * time.Minute
	defaultPassiveConfirmHosts = 2
	defaultCommonModeThreshold = 2
	defaultThroughputFloorKbps = 256.0 // ~32 KB/s floor before soft quality penalty
	defaultRaceMinDelay        = 450 * time.Millisecond
	defaultRaceMaxDelay        = 900 * time.Millisecond
	defaultRaceBudgetRatio     = 0.20
	maxStickyEntries           = 4096
	maxHistoryEntries          = 200
	maxConcurrentProbes        = 8
	minThroughputSampleBytes   = 64 * 1024
)

// ErrExitPinnedUnavailable is returned when allow_exit_degradation is false
// and no healthy leaf matches the required exit domain. Callers MUST treat it
// as a terminal fail-closed denial and never degrade to bare leaves or direct.
var ErrExitPinnedUnavailable = errors.New("tier_sticky exit-pinned leaves unavailable")

// TCPRTTBucketBoundsMs defines the fixed cumulative histogram upper bounds (ms)
// for low-cardinality Prometheus TCP RTT reporting.
var TCPRTTBucketBoundsMs = []float64{25, 50, 100, 200, 400, 800, 1500, 3000}

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, TypeTierSticky, New)
}

var (
	_ adapter.OutboundGroup           = (*Group)(nil)
	_ adapter.RoutedOutboundSelector  = (*Group)(nil)
	_ adapter.URLTestGroup            = (*Group)(nil)
	_ adapter.Referrer                = (*Group)(nil)
	_ adapter.InterfaceUpdateListener = (*Group)(nil)
)

// DecisionRecord is a credential-free audit record of selection transitions.
type DecisionRecord struct {
	At       time.Time `json:"at"`
	Network  string    `json:"network"`
	Previous string    `json:"previous,omitempty"`
	Selected string    `json:"selected,omitempty"`
	Reason   string    `json:"reason"`
	Switched bool      `json:"switched"`
}

// LeafSnapshot exposes read-only health telemetry for one candidate leaf.
type LeafSnapshot struct {
	Tag                 string        `json:"tag"`
	Tier                int           `json:"tier"`
	EntryDomain         string        `json:"entryDomain,omitempty"`
	ExitDomain          string        `json:"exitDomain,omitempty"`
	CarrierDomain       string        `json:"carrierDomain,omitempty"`
	Score               float64       `json:"score"`
	EWMAMillis          float64       `json:"ewmaMillis"`
	DeliveryKbps        float64       `json:"deliveryKbps"`
	RetransRate         float64       `json:"retransRate"`
	Inflight            int64         `json:"inflight"`
	ActiveCarriers      int           `json:"active_carriers,omitempty"`
	ConsecutiveFailures int           `json:"consecutiveFailures"`
	EjectedUntil        *time.Time    `json:"ejectedUntil,omitempty"`
	ActiveTCP           bool          `json:"activeTcp"`
	ActiveUDP           bool          `json:"activeUdp"`
	LastProbe           time.Duration `json:"lastProbe,omitempty"`
}

// TierMetricsSnapshot exposes bounded, leaf-free per-tier monotonic counters
// for low-cardinality Prometheus/VictoriaMetrics scraping.
type TierMetricsSnapshot struct {
	Tier            int      `json:"tier"`
	FlowsOK         uint64   `json:"flowsOk"`
	FlowsErr        uint64   `json:"flowsErr"`
	ActiveCarriers  int      `json:"activeCarriers"`
	TCPInfoOK       uint64   `json:"tcpInfoOk"`
	TCPInfoUnavail  uint64   `json:"tcpInfoUnavail"`
	TCPRetransTotal uint64   `json:"tcpRetransTotal"`
	TCPRTTBuckets   []uint64 `json:"tcpRttBuckets"`
	TCPRTTSumMs     float64  `json:"tcpRttSumMs"`
	TCPRTTCount     uint64   `json:"tcpRttCount"`
	ProbeOK         uint64   `json:"probeOk"`
	ProbeErr        uint64   `json:"probeErr"`
}

// StickinessTotals holds monotonic destination-stickiness outcome counts.
type StickinessTotals struct {
	Hit              uint64 `json:"hit"`
	Miss             uint64 `json:"miss"`
	SpillConcurrency uint64 `json:"spillConcurrency"`
	SpillDegraded    uint64 `json:"spillDegraded"`
}

// GroupSnapshot exposes read-only telemetry for status APIs / libbox / metrics.
type GroupSnapshot struct {
	Tag                   string                `json:"tag"`
	DispatchMode          string                `json:"dispatchMode"`
	RequiredExit          string                `json:"requiredExit,omitempty"`
	AllowExitDegradation  bool                  `json:"allowExitDegradation"`
	SelectedTCP           string                `json:"selectedTcp,omitempty"`
	SelectedUDP           string                `json:"selectedUdp,omitempty"`
	CommonModeFrozen      bool                  `json:"commonModeFrozen"`
	HedgeAttempts         uint64                `json:"hedgeAttempts"`
	HedgeWins             uint64                `json:"hedgeWins"`
	ExitPinnedUnavailable uint64                `json:"exitPinnedUnavailable"`
	ResolvedIPOverlaps    uint64                `json:"resolvedIpOverlaps"`
	Stickiness            StickinessTotals      `json:"stickiness"`
	TierMetrics           []TierMetricsSnapshot `json:"tierMetrics,omitempty"`
	Telemetry             *telemetry.StoreStats `json:"telemetry,omitempty"`
	TelemetryStoreName    string                `json:"telemetryStoreName,omitempty"`
	Leaves                []LeafSnapshot        `json:"leaves"`
	RecentHistory         []DecisionRecord      `json:"recentHistory,omitempty"`
}

type tierMetricCounters struct {
	flowsOK         uint64
	flowsErr        uint64
	tcpInfoOK       uint64
	tcpInfoUnavail  uint64
	tcpRetransTotal uint64
	tcpRTTBuckets   [8]uint64
	tcpRTTSumMs     float64
	tcpRTTCount     uint64
	probeOK         uint64
	probeErr        uint64
}

type leafState struct {
	tag           string
	outbound      adapter.Outbound
	tier          int
	domains       FailureDomainOptions
	inflight      *leafInflight
	activationGen uint64
	lastRemoteIP  netip.Addr

	// Per-network health & passive telemetry (protected by Group.mu)
	tcp netHealth
	udp netHealth
}

// leafInflight is shared by successive metadata versions of the same leaf.
type leafInflight struct {
	total         atomic.Int64 // Total active attempts and connections, for load balancing.
	mu            sync.Mutex
	byDestination map[string]int64
}

func (i *leafInflight) adjust(destHost string, delta int64) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.byDestination == nil {
		i.byDestination = make(map[string]int64)
	}
	count := i.byDestination[destHost] + delta
	if count == 0 {
		delete(i.byDestination, destHost)
	} else {
		i.byDestination[destHost] = count
	}
	i.total.Add(delta)
}

func (i *leafInflight) Load() int64 { return i.total.Load() }

func (i *leafInflight) destinationCount(destHost string) int64 {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.byDestination[destHost]
}

type netHealth struct {
	ewmaMillis       float64
	hasSample        bool
	deliveryKbps     float64
	hasDelivery      bool
	retransPenalty   float64
	consecutiveFails int
	failRunAt        time.Time
	ejectedUntil     time.Time
	ejectionCount    int
	lastProbe        time.Duration
	lastSuccessAt    time.Time
	// Distinct destination hosts that saw post-write errors in the current window
	postWriteHosts map[string]time.Time
	confirmToken   uint64
}

type stickyEntry struct {
	tag       string
	expiresAt time.Time
}

// Group is the native tier-sticky, attribution-aware, TCP_INFO-informed,
// fail-closed outbound group for Stormbird's sing-box fork.
type Group struct {
	outbound.Adapter
	ctx                    context.Context
	outboundMgr            adapter.OutboundManager
	urlHistory             *urltest.HistoryStorage
	logger                 logger.ContextLogger
	options                Options
	strictTiers            bool
	allowExitDeg           bool
	requiredExit           string
	dispatchMode           string
	stickyTTL              time.Duration
	stickySpillConcurrency int
	probeURL               string
	probeInterval          time.Duration
	fullRankInt            time.Duration
	probeTimeout           time.Duration
	idleTimeout            time.Duration
	lazyTiers              bool
	probeOwner             string

	ewmaAlpha           float64
	tierPenalty         float64
	switchThreshold     float64
	qualityWindow       int
	failureLimit        int
	failureWindow       time.Duration
	baseEjection        time.Duration
	maxEjection         time.Duration
	cooldown            time.Duration
	passiveConfirmHosts int
	commonModeThreshold int
	throughputFloorKbps float64
	standbyCount        int

	raceEnabled  bool
	raceMinDelay time.Duration
	raceMaxDelay time.Duration
	raceBudget   float64

	mu                 sync.RWMutex
	membershipRevision uint64
	probePolicyGen     uint64
	nextActivationGen  uint64
	nextConfirmToken   uint64
	dependencyTags     common.TypedValue[[]string]
	tags               []string
	leaves             map[string]*leafState
	orderedLeaves      []*leafState
	selectedTCP        *leafState
	selectedUDP        *leafState
	pinnedExitTCP      string
	pinnedExitUDP      string
	lastSwitchTCP      time.Time
	lastSwitchUDP      time.Time
	commonModeFrozen   bool
	tierWakes          map[tierWakeKey]*tierWakeState
	tierWakesRevision  uint64
	sticky             map[string]stickyEntry
	history            []DecisionRecord

	// Low-cardinality monotonic metric accumulators (protected by Group.mu
	// except the atomic counters below; never reset across L1 hot-updates).
	stickyTotals          StickinessTotals
	tierMetrics           map[int]*tierMetricCounters
	exitPinnedUnavailable atomic.Uint64
	resolvedIPOverlaps    atomic.Uint64

	// Hedge budget accounting (token bucket: +budgetRatio per normal dial, -1 per hedge)
	hedgeMu       sync.Mutex
	hedgeTokens   float64
	hedgeAttempts atomic.Uint64
	hedgeWins     atomic.Uint64

	lastActive     atomic.Int64
	interruptGroup *interrupt.Group
	telemetry      *telemetryCollector
	runCtx         context.Context
	runCancel      context.CancelFunc
	bgWg           sync.WaitGroup
	probeWake      chan struct{}

	// Test hooks
	nowFn   func() time.Time
	probeFn func(ctx context.Context, target string, candidate N.Dialer) (time.Duration, error)
}

func New(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	if len(options.Outbounds) == 0 {
		return nil, E.New("tier_sticky requires at least one outbound")
	}
	for i, member := range options.Outbounds {
		if member == "" {
			return nil, E.New("tier_sticky outbound tag must not be empty")
		}
		if member == tag {
			return nil, E.New("tier_sticky outbound cannot reference itself: ", tag)
		}
		if slices.Contains(options.Outbounds[:i], member) {
			return nil, E.New("duplicate outbound tag: ", member)
		}
	}
	dispatchMode := options.DispatchMode
	if dispatchMode == "" {
		dispatchMode = "sticky"
	}
	if dispatchMode != "sticky" && dispatchMode != "p2c_weighted" {
		return nil, E.New("unsupported tier_sticky dispatch_mode: ", dispatchMode)
	}
	strictTiers := true
	if options.StrictTiers != nil {
		strictTiers = *options.StrictTiers
	}
	if options.RequiredExit != "" && options.AllowExitDegradation != nil && *options.AllowExitDegradation {
		return nil, E.New("tier_sticky required_exit cannot be combined with allow_exit_degradation=true")
	}
	allowExitDeg := options.RequiredExit == ""
	if options.AllowExitDegradation != nil {
		allowExitDeg = *options.AllowExitDegradation
	}
	if options.Probe.URL != "" {
		u, err := url.Parse(options.Probe.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return nil, E.New("tier_sticky probe.url must be a credential-free https URL")
		}
	}
	if options.StaggerRace.MinDelay > 0 && options.StaggerRace.MaxDelay > 0 && options.StaggerRace.MinDelay > options.StaggerRace.MaxDelay {
		return nil, E.New("tier_sticky stagger_race.min_delay must be <= max_delay")
	}
	g := &Group{
		Adapter:                outbound.NewAdapter(TypeTierSticky, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:                    ctx,
		outboundMgr:            service.FromContext[adapter.OutboundManager](ctx),
		urlHistory:             service.PtrFromContext[urltest.HistoryStorage](ctx),
		logger:                 logger,
		options:                options,
		strictTiers:            strictTiers,
		allowExitDeg:           allowExitDeg,
		requiredExit:           options.RequiredExit,
		dispatchMode:           dispatchMode,
		stickyTTL:              time.Duration(options.DestinationStickiness),
		stickySpillConcurrency: max(1, options.StickySpillConcurrency),
		probeURL:               orDefaultString(options.Probe.URL, defaultProbeURL),
		probeInterval:          orDefaultDuration(time.Duration(options.Probe.Interval), defaultProbeInterval),
		fullRankInt:            orDefaultDuration(time.Duration(options.Probe.FullRankInterval), defaultFullRankInterval),
		probeTimeout:           orDefaultDuration(time.Duration(options.Probe.Timeout), defaultProbeTimeout),
		idleTimeout:            orDefaultDuration(time.Duration(options.Probe.IdleTimeout), defaultIdleTimeout),
		lazyTiers:              options.Probe.LazyTiers,
		probeOwner:             orDefaultString(options.Probe.Owner, "tier_sticky:"+tag),
		ewmaAlpha:              orDefaultFloat(options.Failover.EWMAAlpha, defaultEWMAAlpha),
		tierPenalty:            max(1.0, orDefaultFloat(options.Failover.TierPenalty, defaultTierPenalty)),
		switchThreshold:        orDefaultFloat(options.Failover.SwitchThreshold, defaultSwitchThreshold),
		qualityWindow:          max(1, orDefaultInt(options.Failover.QualityWindow, defaultQualityWindow)),
		failureLimit:           max(1, orDefaultInt(options.Failover.FailureLimit, defaultFailureLimit)),
		failureWindow:          orDefaultDuration(time.Duration(options.Failover.FailureWindow), defaultFailureWindow),
		baseEjection:           orDefaultDuration(time.Duration(options.Failover.BaseEjection), defaultBaseEjection),
		maxEjection:            orDefaultDuration(time.Duration(options.Failover.MaxEjection), defaultMaxEjection),
		cooldown:               orDefaultDuration(time.Duration(options.Failover.Cooldown), defaultCooldown),
		passiveConfirmHosts:    max(1, orDefaultInt(options.Failover.PassiveConfirmHosts, defaultPassiveConfirmHosts)),
		commonModeThreshold:    max(2, orDefaultInt(options.Failover.CommonModeThreshold, defaultCommonModeThreshold)),
		throughputFloorKbps:    orDefaultFloat(options.Failover.ThroughputFloorKbps, defaultThroughputFloorKbps),
		standbyCount:           max(0, options.Failover.StandbyCount),
		raceEnabled:            options.StaggerRace.Enabled,
		raceMinDelay:           orDefaultDuration(time.Duration(options.StaggerRace.MinDelay), defaultRaceMinDelay),
		raceMaxDelay:           orDefaultDuration(time.Duration(options.StaggerRace.MaxDelay), defaultRaceMaxDelay),
		raceBudget:             clampFloat(orDefaultFloat(options.StaggerRace.BudgetRatio, defaultRaceBudgetRatio), 0.01, 0.5),
		tags:                   slices.Clone(options.Outbounds),
		leaves:                 make(map[string]*leafState, len(options.Outbounds)),
		sticky:                 make(map[string]stickyEntry),
		tierMetrics:            make(map[int]*tierMetricCounters),
		hedgeTokens:            1.0,
		interruptGroup:         interrupt.NewGroup(),
		probeWake:              make(chan struct{}, 1),
	}
	if options.Failover.StandbyCount == 0 {
		g.standbyCount = 1
	}
	if g.raceMaxDelay < g.raceMinDelay {
		g.raceMaxDelay = g.raceMinDelay
	}
	tc, err := newTelemetryCollector(ctx, tag, options.Telemetry)
	if err != nil {
		return nil, E.Cause(err, "init tier_sticky telemetry")
	}
	g.telemetry = tc
	g.dependencyTags.Store(slices.Clone(options.Outbounds))
	return g, nil
}

func defaultURLTestProbe(ctx context.Context, target string, candidate N.Dialer) (time.Duration, error) {
	delay, err := urltest.URLTest(ctx, target, candidate)
	return time.Duration(delay) * time.Millisecond, err
}

func (g *Group) now() time.Time {
	if g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

func (g *Group) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		g.mu.Lock()
		defer g.mu.Unlock()
		g.leaves = make(map[string]*leafState, len(g.tags))
		g.orderedLeaves = make([]*leafState, 0, len(g.tags))
		for i, tag := range g.tags {
			detour, loaded := g.outboundMgr.Outbound(tag)
			if !loaded {
				return E.New("outbound ", i, " not found: ", tag)
			}
			if _, nested := detour.(adapter.OutboundGroup); nested {
				return E.New("tier_sticky does not support nested outbound group: ", tag)
			}
			if _, nested := detour.(adapter.RoutedOutboundSelector); nested {
				return E.New("tier_sticky does not support nested outbound selector: ", tag)
			}
			g.nextActivationGen++
			ls := &leafState{
				tag:           tag,
				outbound:      detour,
				tier:          g.options.Tiers[tag],
				domains:       g.options.FailureDomains[tag],
				inflight:      new(leafInflight),
				activationGen: g.nextActivationGen,
			}
			ls.tcp.postWriteHosts = make(map[string]time.Time)
			ls.udp.postWriteHosts = make(map[string]time.Time)
			g.leaves[tag] = ls
			g.orderedLeaves = append(g.orderedLeaves, ls)
		}
		if g.requiredExit != "" {
			matched := false
			for _, ls := range g.orderedLeaves {
				if ls.domains.Exit == g.requiredExit {
					matched = true
					break
				}
			}
			if !matched {
				return E.New("tier_sticky required_exit has no matching outbound: ", g.requiredExit)
			}
		}
		g.initDefaultSelectionsLocked()
	case adapter.StartStateStarted:
		g.lastActive.Store(g.now().UnixNano())
		g.runCtx, g.runCancel = context.WithCancel(context.WithoutCancel(g.ctx))
		if g.telemetry != nil {
			if err := g.telemetry.Start(); err != nil {
				return E.Cause(err, "open tier_sticky telemetry")
			}
			g.bgWg.Add(1)
			go g.rollupLoop()
		}
		g.bgWg.Add(1)
		go g.probeLoop()
		scope.Add(g.Close)
	}
	return nil
}

func (g *Group) inferInitialExitLocked(network string) string {
	if g.allowExitDeg {
		return ""
	}
	if g.requiredExit != "" {
		return g.requiredExit
	}
	if g.options.Default != "" {
		if ls := g.leaves[g.options.Default]; ls != nil && supportsNetwork(ls.outbound, network) && ls.domains.Exit != "" {
			return ls.domains.Exit
		}
	}
	var best *leafState
	for _, ls := range g.orderedLeaves {
		if !supportsNetwork(ls.outbound, network) || ls.domains.Exit == "" {
			continue
		}
		if best == nil || ls.tier < best.tier {
			best = ls
		}
	}
	if best != nil {
		return best.domains.Exit
	}
	return ""
}

func (g *Group) requiredExitLocked(network string) string {
	if g.allowExitDeg {
		return ""
	}
	if g.requiredExit != "" {
		return g.requiredExit
	}
	if N.NetworkName(network) == N.NetworkUDP {
		return g.pinnedExitUDP
	}
	return g.pinnedExitTCP
}

func (g *Group) pickInitialLocked(network string) *leafState {
	pinnedExit := g.requiredExitLocked(network)
	if g.options.Default != "" {
		if ls := g.leaves[g.options.Default]; ls != nil && supportsNetwork(ls.outbound, network) {
			if pinnedExit == "" || ls.domains.Exit == pinnedExit {
				return ls
			}
		}
	}
	var best *leafState
	for _, ls := range g.orderedLeaves {
		if !supportsNetwork(ls.outbound, network) {
			continue
		}
		if pinnedExit != "" && ls.domains.Exit != pinnedExit {
			continue
		}
		if best == nil || ls.tier < best.tier {
			best = ls
		}
	}
	return best
}

func (g *Group) selectReplacementLocked(network string, now time.Time) *leafState {
	if best := g.pickBestLocked(network, now); best != nil {
		return best
	}
	if !g.allowExitDeg && g.requiredExitLocked(network) != "" {
		return nil
	}
	return g.pickInitialLocked(network)
}

func (g *Group) selectReplacementForExitLocked(network, pinnedExit string, now time.Time) *leafState {
	if !g.allowExitDeg {
		if g.requiredExit != "" {
			pinnedExit = g.requiredExit
		}
		if pinnedExit != "" {
			return g.pickBestForExitLocked(network, pinnedExit, now)
		}
	}
	return g.selectReplacementLocked(network, now)
}

func (g *Group) initDefaultSelectionsLocked() {
	if !g.allowExitDeg {
		g.pinnedExitTCP = g.inferInitialExitLocked(N.NetworkTCP)
		g.pinnedExitUDP = g.inferInitialExitLocked(N.NetworkUDP)
	}
	g.selectedTCP = g.pickInitialLocked(N.NetworkTCP)
	g.selectedUDP = g.pickInitialLocked(N.NetworkUDP)
}

// Close cancels all background probes/races immediately and returns promptly
// (well within the 5-second Stormbird rollback budget).
func (g *Group) Close() error {
	if g.runCancel != nil {
		g.runCancel()
	}
	done := make(chan struct{})
	go func() {
		g.bgWg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	if g.telemetry != nil {
		_ = g.telemetry.Close(g.Snapshot())
	}
	return nil
}

func (g *Group) rollupLoop() {
	defer g.bgWg.Done()
	defer func() { _ = recover() }()
	ticker := time.NewTicker(g.telemetry.rollupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-g.runCtx.Done():
			return
		case <-ticker.C:
			g.telemetry.emitRollup(g.Snapshot())
		}
	}
}

func (g *Group) All() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return slices.Clone(g.tags)
}

func (g *Group) Dependencies() []string {
	return slices.Clone(g.dependencyTags.Load())
}

func (g *Group) Selected(network string) adapter.Outbound {
	g.mu.RLock()
	defer g.mu.RUnlock()
	ls := g.selectedLocked(network)
	if ls == nil {
		return nil
	}
	return ls.outbound
}

func (g *Group) selectedLocked(network string) *leafState {
	if N.NetworkName(network) == N.NetworkUDP {
		return g.selectedUDP
	}
	return g.selectedTCP
}

func (g *Group) AttachConnection(closer io.Closer) func() {
	g.touch()
	return g.interruptGroup.Add(closer, true)
}

// References implements sing-box v1.14.6 two-return adapter.Referrer, returning
// active selections PLUS designated healthy same-tier standbys so upstream
// ReferenceManager keeps their warm h2mux/smux idle sessions alive.
func (g *Group) referencesLocked() []string {
	seen := make(map[string]struct{}, 4)
	refs := make([]string, 0, 4)
	add := func(tag string) {
		if tag == "" {
			return
		}
		if _, ok := seen[tag]; ok {
			return
		}
		seen[tag] = struct{}{}
		refs = append(refs, tag)
	}
	if g.selectedTCP != nil {
		add(g.selectedTCP.tag)
	}
	if g.selectedUDP != nil {
		add(g.selectedUDP.tag)
	}
	if g.selectedTCP != nil {
		now := g.now()
		siblings := g.sameTierExitSiblingsLocked(g.selectedTCP, N.NetworkTCP, now)
		if g.dispatchMode == "p2c_weighted" {
			for _, sib := range siblings {
				add(sib.tag)
			}
		} else if g.standbyCount > 0 {
			ordered := g.orderSiblingsByDiversityLocked(g.selectedTCP, siblings)
			added := 0
			for _, sib := range ordered {
				if added >= g.standbyCount {
					break
				}
				if _, exists := seen[sib.tag]; exists {
					continue
				}
				add(sib.tag)
				added++
			}
		}
	}
	return refs
}

func (g *Group) References() ([]string, []string) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.referencesLocked(), nil
}

func (g *Group) notifyReferences() {
	if g.urlHistory != nil {
		g.urlHistory.NotifyUpdated()
	}
}

// InterfaceUpdated clears stale ejection backoffs when the OS network changes
// (e.g. MacBook Air Wi-Fi recovery or iOS cellular/Wi-Fi handoff).
func (g *Group) InterfaceUpdated(_ context.Context) {
	g.mu.Lock()
	for _, ls := range g.orderedLeaves {
		ls.tcp.ejectedUntil = time.Time{}
		ls.tcp.ejectionCount = 0
		ls.tcp.consecutiveFails = 0
		ls.udp.ejectedUntil = time.Time{}
		ls.udp.ejectionCount = 0
		ls.udp.consecutiveFails = 0
	}
	g.commonModeFrozen = false
	g.resetTierWakeBackoffLocked(time.Time{})
	g.mu.Unlock()
	g.triggerBackgroundProbe("")
}

func (g *Group) touch() {
	g.lastActive.Store(g.now().UnixNano())
}

// SelectForRoute implements adapter.RoutedOutboundSelector so route/route.go
// calls into tier_sticky with full destination metadata while preserving exact
// leaf attribution in metadata.OutboundChain and dialer lease release.
func (g *Group) SelectForRoute(network string, metadata adapter.InboundContext) (adapter.Outbound, func(), error) {
	g.touch()
	netName := N.NetworkName(network)
	destHost := destinationKey(metadata)

	g.mu.Lock()
	primary, racer, err := g.chooseForRouteLocked(netName, destHost)
	if err != nil {
		g.mu.Unlock()
		return nil, nil, err
	}
	primaryDialer, releasePrimary, err := acquireLeafLease(primary.outbound)
	if err != nil {
		g.mu.Unlock()
		return nil, nil, err
	}
	var racerDialer N.Dialer
	var releaseRacer func()
	if racer != nil && netName == N.NetworkTCP {
		if rd, rel, rErr := acquireLeafLease(racer.outbound); rErr == nil {
			racerDialer, releaseRacer = rd, rel
		} else {
			racer = nil
		}
	}
	g.mu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			if releasePrimary != nil {
				releasePrimary()
			}
			if releaseRacer != nil {
				releaseRacer()
			}
		})
	}
	wrapped := &routedLeafOutbound{
		group:       g,
		primary:     primary,
		primaryDial: primaryDialer,
		racer:       racer,
		racerDial:   racerDialer,
		destHost:    destHost,
		network:     netName,
	}
	return wrapped, release, nil
}

func acquireLeafLease(member adapter.Outbound) (N.Dialer, func(), error) {
	if leaser, ok := member.(adapter.OutboundWithDialerLease); ok {
		return leaser.AcquireDialer()
	}
	return member, func() {}, nil
}

func (g *Group) recordStickinessLocked(outcome string) {
	switch outcome {
	case "hit":
		g.stickyTotals.Hit++
	case "spill_concurrency":
		g.stickyTotals.SpillConcurrency++
	case "spill_degraded":
		g.stickyTotals.SpillDegraded++
	default:
		g.stickyTotals.Miss++
	}
	g.telemetry.recordStickyOutcome(outcome)
}

func (g *Group) chooseForRouteLocked(network, destHost string) (primary *leafState, racer *leafState, err error) {
	now := g.now()
	active := g.selectedLocked(network)
	pinnedExit := g.requiredExitLocked(network)
	if !g.allowExitDeg && pinnedExit != "" {
		if active == nil || active.domains.Exit != pinnedExit || !supportsNetwork(active.outbound, network) || g.isEjectedLocked(active, network, now) {
			next := g.pickBestForExitLocked(network, pinnedExit, now)
			if next == nil {
				ejectedCount := 0
				for _, ls := range g.orderedLeaves {
					if supportsNetwork(ls.outbound, network) && ls.domains.Exit == pinnedExit && g.isEjectedLocked(ls, network, now) {
						ejectedCount++
					}
				}
				g.exitPinnedUnavailable.Add(1)
				g.telemetry.recordExitPinnedUnavailable(pinnedExit, network, ejectedCount)
				return nil, nil, fmt.Errorf("%w: group=%s required_exit=%s network=%s ejected=%d", ErrExitPinnedUnavailable, g.Tag(), pinnedExit, network, ejectedCount)
			}
			active = next
			g.setSelectedLocked(network, active, "exit_pinned_select")
		}
	} else if active == nil {
		active = g.pickBestLocked(network, now)
		if active == nil {
			return nil, nil, E.New("no supported proxy outbound available for ", network)
		}
		g.setSelectedLocked(network, active, "bootstrap")
	}

	// Destination stickiness (strictly within active tier & exit_domain),
	// automatically bypassed if the pinned leaf degraded sharply relative to a sibling.
	if g.stickyTTL > 0 && destHost != "" {
		if entry, ok := g.sticky[destHost]; ok && now.Before(entry.expiresAt) {
			if ls := g.leaves[entry.tag]; ls != nil &&
				supportsNetwork(ls.outbound, network) &&
				!g.isEjectedLocked(ls, network, now) &&
				g.sameContract(ls, active) {
				stickyScore := g.scoreLocked(ls, network, now)
				bestScore := stickyScore
				for _, cand := range g.healthySameContractLocked(active, network, now) {
					if sc := g.scoreLocked(cand, network, now); sc < bestScore {
						bestScore = sc
					}
				}
				if stickyScore <= bestScore*1.6 {
					if g.dispatchMode == "p2c_weighted" && ls.inflight.destinationCount(destHost) >= int64(g.stickySpillConcurrency) {
						// Concurrency-aware stickiness: spill parallel flows to
						// healthy same-tier/same-exit siblings for multi-entry throughput.
						g.recordStickinessLocked("spill_concurrency")
					} else {
						g.recordStickinessLocked("hit")
						primary = ls
					}
				} else {
					g.recordStickinessLocked("spill_degraded")
				}
			} else {
				g.recordStickinessLocked("miss")
			}
		} else {
			g.recordStickinessLocked("miss")
		}
	}

	// P2C weighted dispatch across healthy same-tier, same-exit leaves.
	if primary == nil && g.dispatchMode == "p2c_weighted" {
		cands := g.healthySameContractLocked(active, network, now)
		if len(cands) >= 2 {
			i := rand.IntN(len(cands))
			j := rand.IntN(len(cands) - 1)
			if j >= i {
				j++
			}
			a, b := cands[i], cands[j]
			if g.p2cCostLocked(a, network, now) <= g.p2cCostLocked(b, network, now) {
				primary = a
			} else {
				primary = b
			}
		} else if len(cands) == 1 {
			primary = cands[0]
		}
	}

	if primary == nil {
		primary = active
	}
	if g.stickyTTL > 0 && destHost != "" {
		g.putStickyLocked(destHost, primary.tag, now.Add(g.stickyTTL))
	}

	// Payload-free staggered race candidate: strictly same tier & same exit_domain,
	// preferring distinct entry_domain AND distinct resolved remote dial IP.
	if g.raceEnabled && network == N.NetworkTCP {
		siblings := g.sameTierExitSiblingsLocked(primary, network, now)
		if len(siblings) > 0 {
			racer = g.pickDiverseSiblingLocked(primary, siblings)
		}
	}
	return primary, racer, nil
}

func leafActiveRemoteIPs(ls *leafState) []netip.Addr {
	if ls == nil {
		return nil
	}
	var ips []netip.Addr
	if ls.outbound != nil {
		if ci, ok := ls.outbound.(tcpinfo.CarrierInspector); ok {
			ips = ci.ActiveCarrierRemoteIPs()
		}
	}
	if len(ips) > 0 {
		return ips
	}
	if ls.lastRemoteIP.IsValid() {
		return []netip.Addr{ls.lastRemoteIP}
	}
	return nil
}

func remoteIPRelation(a, b []netip.Addr) (overlap, distinct bool) {
	if len(a) == 0 || len(b) == 0 {
		return false, false
	}
	for _, ipa := range a {
		if slices.Contains(b, ipa) {
			return true, false
		}
	}
	return false, true
}

func (g *Group) siblingDiversityRank(primary, cand *leafState) int {
	diffEntry := primary.domains.Entry != "" && cand.domains.Entry != primary.domains.Entry
	sameIP, diffIP := remoteIPRelation(leafActiveRemoteIPs(primary), leafActiveRemoteIPs(cand))
	switch {
	case diffEntry && diffIP:
		return 0
	case diffIP:
		return 1
	case diffEntry && !sameIP:
		return 2
	case !sameIP:
		return 3
	default:
		return 4
	}
}

func (g *Group) orderSiblingsByDiversityLocked(primary *leafState, siblings []*leafState) []*leafState {
	if primary == nil || len(siblings) <= 1 {
		return siblings
	}
	ordered := slices.Clone(siblings)
	slices.SortStableFunc(ordered, func(a, b *leafState) int {
		ra := g.siblingDiversityRank(primary, a)
		rb := g.siblingDiversityRank(primary, b)
		if ra < rb {
			return -1
		}
		if ra > rb {
			return 1
		}
		return 0
	})
	return ordered
}

func (g *Group) pickDiverseSiblingLocked(primary *leafState, siblings []*leafState) *leafState {
	if len(siblings) == 0 {
		return nil
	}
	ordered := g.orderSiblingsByDiversityLocked(primary, siblings)
	chosen := ordered[0]
	if sameIP, _ := remoteIPRelation(leafActiveRemoteIPs(primary), leafActiveRemoteIPs(chosen)); sameIP {
		g.resolvedIPOverlaps.Add(1)
	}
	return chosen
}

func (g *Group) sameContract(a, b *leafState) bool {
	if a == nil || b == nil {
		return false
	}
	if g.strictTiers && a.tier != b.tier {
		return false
	}
	if a.domains.Exit != b.domains.Exit {
		return false
	}
	return true
}

func (g *Group) healthySameContractLocked(anchor *leafState, network string, now time.Time) []*leafState {
	out := make([]*leafState, 0, len(g.orderedLeaves))
	for _, ls := range g.orderedLeaves {
		if !supportsNetwork(ls.outbound, network) {
			continue
		}
		if !g.sameContract(ls, anchor) {
			continue
		}
		if g.isEjectedLocked(ls, network, now) {
			continue
		}
		out = append(out, ls)
	}
	return out
}

func (g *Group) sameTierExitSiblingsLocked(primary *leafState, network string, now time.Time) []*leafState {
	cands := g.healthySameContractLocked(primary, network, now)
	siblings := make([]*leafState, 0, len(cands))
	primaryHasDetour := primary != nil && primary.outbound != nil && len(primary.outbound.Dependencies()) > 0
	for _, ls := range cands {
		if ls.tag == primary.tag {
			continue
		}
		// Staggered racing and standby retention strictly require equal tier
		// (even when strict_tiers=false for primary dispatch) and matching
		// detour posture so a detoured leaf never races against a bare leaf.
		if ls.tier != primary.tier {
			continue
		}
		lsHasDetour := ls.outbound != nil && len(ls.outbound.Dependencies()) > 0
		if lsHasDetour != primaryHasDetour {
			continue
		}
		siblings = append(siblings, ls)
	}
	slices.SortFunc(siblings, func(a, b *leafState) int {
		sa := g.scoreLocked(a, network, now)
		sb := g.scoreLocked(b, network, now)
		if sa < sb {
			return -1
		}
		if sa > sb {
			return 1
		}
		return 0
	})
	return siblings
}

func (g *Group) putStickyLocked(host, tag string, exp time.Time) {
	if len(g.sticky) >= maxStickyEntries {
		// Evict expired first; if still full, drop an arbitrary bounded batch.
		now := g.now()
		for k, v := range g.sticky {
			if !now.Before(v.expiresAt) {
				delete(g.sticky, k)
			}
		}
		for k := range g.sticky {
			if len(g.sticky) < maxStickyEntries {
				break
			}
			delete(g.sticky, k)
		}
	}
	g.sticky[host] = stickyEntry{tag: tag, expiresAt: exp}
}

func (g *Group) healthPtr(ls *leafState, network string) *netHealth {
	if N.NetworkName(network) == N.NetworkUDP {
		return &ls.udp
	}
	return &ls.tcp
}

func (g *Group) isEjectedLocked(ls *leafState, network string, now time.Time) bool {
	h := g.healthPtr(ls, network)
	return !h.ejectedUntil.IsZero() && now.Before(h.ejectedUntil)
}

func (g *Group) scoreLocked(ls *leafState, network string, now time.Time) float64 {
	h := g.healthPtr(ls, network)
	if g.isEjectedLocked(ls, network, now) {
		return math.Inf(1)
	}
	baseRTT := h.ewmaMillis
	if !h.hasSample || baseRTT <= 0 {
		baseRTT = 300.0
	}
	// Passive TCP_INFO / throughput quality multiplier: penalizes "204-healthy
	// but 20 KB/s stalled" leaves so new flows smoothly move to healthy siblings.
	throughputMult := 1.0
	if h.hasDelivery && g.throughputFloorKbps > 0 && h.deliveryKbps < g.throughputFloorKbps {
		ratio := g.throughputFloorKbps / max(h.deliveryKbps, 8.0)
		throughputMult = min(ratio, 20.0)
	}
	retransMult := 1.0 + h.retransPenalty*4.0
	tierMult := math.Pow(g.tierPenalty, float64(max(0, ls.tier)))
	return baseRTT * throughputMult * retransMult * tierMult
}

func (g *Group) p2cCostLocked(ls *leafState, network string, now time.Time) float64 {
	return g.scoreLocked(ls, network, now) * (1.0 + 0.15*float64(ls.inflight.Load()))
}

func (g *Group) pickBestLocked(network string, now time.Time) *leafState {
	return g.pickBestForExitLocked(network, g.requiredExitLocked(network), now)
}

func (g *Group) pickBestForExitLocked(network, pinnedExit string, now time.Time) *leafState {
	eligible := make([]*leafState, 0, len(g.orderedLeaves))
	fallbackAll := make([]*leafState, 0, len(g.orderedLeaves))
	for _, ls := range g.orderedLeaves {
		if !supportsNetwork(ls.outbound, network) {
			continue
		}
		if pinnedExit != "" && ls.domains.Exit != pinnedExit {
			continue
		}
		fallbackAll = append(fallbackAll, ls)
		if !g.isEjectedLocked(ls, network, now) {
			eligible = append(eligible, ls)
		}
	}
	// Strict exit-pinned groups (allow_exit_degradation=false) fail closed with
	// ErrExitPinnedUnavailable once all matching leaves are ejected instead of
	// dialing dead leaves or degrading to non-matching exits.
	if len(eligible) == 0 {
		if !g.allowExitDeg && pinnedExit != "" {
			return nil
		}
		eligible = fallbackAll
	}
	if len(eligible) == 0 {
		return nil
	}

	minTier := math.MaxInt
	if g.strictTiers {
		for _, ls := range eligible {
			if ls.tier < minTier {
				minTier = ls.tier
			}
		}
	}
	var best *leafState
	bestScore := math.Inf(1)
	for _, ls := range eligible {
		if g.strictTiers && ls.tier != minTier {
			continue
		}
		sc := g.scoreLocked(ls, network, now)
		if best == nil || sc < bestScore {
			best, bestScore = ls, sc
		}
	}
	return best
}

func (g *Group) setSelectedLocked(network string, next *leafState, reason string) bool {
	var prev *leafState
	if network == N.NetworkUDP {
		prev = g.selectedUDP
		g.selectedUDP = next
		g.lastSwitchUDP = g.now()
	} else {
		prev = g.selectedTCP
		g.selectedTCP = next
		g.lastSwitchTCP = g.now()
	}
	switched := prev != nil && next != nil && prev.tag != next.tag
	prevTag, nextTag := "", ""
	if prev != nil {
		prevTag = prev.tag
	}
	if next != nil {
		nextTag = next.tag
	}
	g.recordHistoryLocked(DecisionRecord{
		At:       g.now(),
		Network:  network,
		Previous: prevTag,
		Selected: nextTag,
		Reason:   reason,
		Switched: switched,
	})
	return switched
}

func (g *Group) recordHistoryLocked(rec DecisionRecord) {
	if len(g.history) >= maxHistoryEntries {
		copy(g.history, g.history[1:])
		g.history[len(g.history)-1] = rec
	} else {
		g.history = append(g.history, rec)
	}
	if g.telemetry != nil {
		g.telemetry.recordDecision(rec, g.snapshotLocked())
	}
}

// recordEntryDialResult attributes entry-stage dial success/failure directly.
func (g *Group) recordEntryDialResult(ls *leafState, network string, dur time.Duration, err error) {
	now := g.now()
	switched := false
	g.mu.Lock()
	if current, ok := g.leaves[ls.tag]; !ok || current != ls {
		g.mu.Unlock()
		return
	}
	h := g.healthPtr(ls, network)
	if err == nil {
		// Warm h2mux/smux stream opens return in <1ms locally without traversing
		// the network; only feed real network dial durations (>=15ms) into RTT
		// EWMA so a lossy warm mux session cannot masquerade as 1ms.
		if dur >= 15*time.Millisecond {
			ms := float64(dur.Milliseconds())
			if !h.hasSample {
				h.ewmaMillis = ms
				h.hasSample = true
			} else {
				h.ewmaMillis = g.ewmaAlpha*ms + (1-g.ewmaAlpha)*h.ewmaMillis
			}
		}
		h.consecutiveFails = 0
		h.ejectionCount = 0
		h.ejectedUntil = time.Time{}
		h.lastSuccessAt = now
		g.mu.Unlock()
		return
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) {
		g.mu.Unlock()
		return
	}
	switched = g.applyFailureLocked(ls, network, now, "entry_dial_failure")
	g.mu.Unlock()
	if switched {
		g.notifyReferences()
	}
}

// recordPassiveTTFB records passive first-write-to-first-read latency (e.g. TLS
// ClientHello -> ServerHello) observed on real client traffic, capturing real
// tunnel RTT even over warm h2mux/smux sessions with zero extra probes.
func (g *Group) recordPassiveTTFB(ls *leafState, network string, ttfb time.Duration) {
	if ttfb < 5*time.Millisecond || ttfb > 4*time.Second {
		return
	}
	now := g.now()
	switched := false
	g.mu.Lock()
	if current, ok := g.leaves[ls.tag]; !ok || current != ls {
		g.mu.Unlock()
		return
	}
	h := g.healthPtr(ls, network)
	ms := float64(ttfb.Milliseconds())
	if !h.hasSample {
		h.ewmaMillis = ms
		h.hasSample = true
	} else {
		h.ewmaMillis = g.ewmaAlpha*ms + (1-g.ewmaAlpha)*h.ewmaMillis
	}
	active := g.selectedLocked(network)
	if active != nil && active.tag == ls.tag && !g.commonModeFrozen {
		best := g.pickBestLocked(network, now)
		if best != nil && best.tag != active.tag {
			activeScore := g.scoreLocked(active, network, now)
			bestScore := g.scoreLocked(best, network, now)
			if bestScore < activeScore*(1.0-g.switchThreshold) {
				switched = g.setSelectedLocked(network, best, "passive_ttfb_switch")
			}
		}
	}
	g.mu.Unlock()
	if switched {
		g.notifyReferences()
	}
}

// recordPostWriteError NEVER ejects a leaf directly (preventing a single dead
// destination from ejecting healthy leaves). Once >= passiveConfirmHosts distinct
// destination hosts fail within failureWindow, it immediately triggers an
// out-of-band confirmation probe on that exact leaf.
func (g *Group) recordPostWriteError(ls *leafState, network, destHost string, err error) {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return
	}
	if destHost == "" {
		destHost = "_unknown"
	}
	now := g.now()
	var confirmTok uint64

	g.mu.Lock()
	if current, ok := g.leaves[ls.tag]; !ok || current != ls {
		g.mu.Unlock()
		return
	}
	cutoff := now.Add(-g.failureWindow)
	h := g.healthPtr(ls, network)
	if h.postWriteHosts == nil {
		h.postWriteHosts = make(map[string]time.Time)
	}
	for host, ts := range h.postWriteHosts {
		if ts.Before(cutoff) {
			delete(h.postWriteHosts, host)
		}
	}
	h.postWriteHosts[destHost] = now
	if len(h.postWriteHosts) >= g.passiveConfirmHosts && h.confirmToken == 0 && g.runCtx != nil && g.runCtx.Err() == nil {
		g.nextConfirmToken++
		confirmTok = g.nextConfirmToken
		h.confirmToken = confirmTok
	}
	g.mu.Unlock()

	if confirmTok != 0 {
		g.triggerBackgroundProbeLeaf(ls, network, confirmTok)
	}
}

// recordPassiveTransport updates passive throughput & TCP_INFO signals without
// interrupting existing streams (new-flow quality steering only).
func (g *Group) recordPassiveTransport(ls *leafState, network string, snap tcpinfo.Snapshot, _ int64, _ time.Duration) {
	switched := false
	g.mu.Lock()
	if current, ok := g.leaves[ls.tag]; !ok || current != ls {
		g.mu.Unlock()
		return
	}
	h := g.healthPtr(ls, network)
	// A flow's wall-clock average includes idle time, so it cannot establish
	// transport congestion when the kernel delivery rate is unavailable.
	if snap.Valid && snap.DeliveryRateBps > 0 {
		kbps := float64(snap.DeliveryRateBps) / 1000.0
		if !h.hasDelivery {
			h.deliveryKbps = kbps
			h.hasDelivery = true
		} else {
			h.deliveryKbps = g.ewmaAlpha*kbps + (1-g.ewmaAlpha)*h.deliveryKbps
		}
	}
	if snap.RemoteIP.IsValid() && ls.lastRemoteIP != snap.RemoteIP {
		beforeRefs := g.referencesLocked()
		ls.lastRemoteIP = snap.RemoteIP
		if !slices.Equal(beforeRefs, g.referencesLocked()) {
			switched = true
		}
	}
	if snap.Valid {
		retransSignal := float64(snap.Lost+snap.Retransmits) / 10.0
		if snap.RcvOOOPack > 16 {
			retransSignal += 0.25
		}
		if retransSignal > 2.0 {
			retransSignal = 2.0
		}
		h.retransPenalty = g.ewmaAlpha*retransSignal + (1-g.ewmaAlpha)*h.retransPenalty
		if snap.RTT > 0 {
			rttMs := float64(snap.RTT.Milliseconds())
			if !h.hasSample {
				h.ewmaMillis = rttMs
				h.hasSample = true
			}
		}
	}
	// Quality-based steering for future flows (never interrupts live healthy flows!).
	now := g.now()
	active := g.selectedLocked(network)
	if active != nil && active.tag == ls.tag && !g.commonModeFrozen {
		best := g.pickBestLocked(network, now)
		if best != nil && best.tag != active.tag {
			activeScore := g.scoreLocked(active, network, now)
			bestScore := g.scoreLocked(best, network, now)
			if bestScore < activeScore*(1.0-g.switchThreshold) {
				switched = g.setSelectedLocked(network, best, "passive_quality_switch")
			}
		}
	}
	g.mu.Unlock()
	if switched {
		g.notifyReferences()
	}
}

func (g *Group) applyFailureLocked(ls *leafState, network string, now time.Time, reason string) bool {
	h := g.healthPtr(ls, network)
	if h.consecutiveFails == 0 || now.Sub(h.failRunAt) > g.failureWindow {
		h.failRunAt = now
		h.consecutiveFails = 1
	} else {
		h.consecutiveFails++
	}
	if h.consecutiveFails < g.failureLimit {
		return false
	}

	// Common-mode carrier protection: if >= commonModeThreshold leaves in the
	// same carrier domain are failing in the same window, freeze switching to
	// avoid peak-hour oscillation storms. Never suppress ejection on a strict
	// exit-pinned group when every leaf matching the required exit is failing
	// (e.g. exit outage), so ErrExitPinnedUnavailable fails closed promptly.
	pinnedExit := g.requiredExitLocked(network)
	isStrictPinned := !g.allowExitDeg && pinnedExit != ""
	if ls.domains.Carrier != "" && !isStrictPinned {
		degradedInCarrier := 0
		for _, other := range g.orderedLeaves {
			if other.domains.Carrier != ls.domains.Carrier {
				continue
			}
			oh := g.healthPtr(other, network)
			if oh.consecutiveFails >= g.failureLimit || g.isEjectedLocked(other, network, now) {
				degradedInCarrier++
			}
		}
		if degradedInCarrier >= g.commonModeThreshold {
			g.commonModeFrozen = true
			g.recordHistoryLocked(DecisionRecord{
				At:       now,
				Network:  network,
				Previous: ls.tag,
				Selected: g.selectedTagLocked(network),
				Reason:   "common_mode_carrier_freeze",
				Switched: false,
			})
			return false
		}
	}

	// Eject leaf with exponential jittered backoff.
	h.ejectionCount++
	dur := g.baseEjection * time.Duration(1<<min(h.ejectionCount-1, 6))
	if dur > g.maxEjection {
		dur = g.maxEjection
	}
	// ±15% jitter avoids synchronized thundering herds.
	jitter := 0.85 + rand.Float64()*0.30
	h.ejectedUntil = now.Add(time.Duration(float64(dur) * jitter))
	h.consecutiveFails = 0

	// Under lazy tier probing, if ejecting this leaf leaves its entire tier
	// unhealthy, immediately wake and probe the next fallback tier.
	if g.lazyTiers {
		g.wakeNextTierLocked(ls.tier, network, now)
	}
	// Switch active selection if the ejected leaf was active.
	active := g.selectedLocked(network)
	if active != nil && active.tag == ls.tag {
		next := g.pickBestLocked(network, now)
		if next == nil && !g.allowExitDeg && pinnedExit != "" {
			return g.setSelectedLocked(network, nil, "exit_pinned_all_ejected")
		}
		if next != nil && next.tag != active.tag {
			return g.setSelectedLocked(network, next, reason)
		}
	}
	return false
}

func (g *Group) selectedTagLocked(network string) string {
	if ls := g.selectedLocked(network); ls != nil {
		return ls.tag
	}
	return ""
}

func (g *Group) tryConsumeHedgeToken() bool {
	g.hedgeMu.Lock()
	defer g.hedgeMu.Unlock()
	if g.hedgeTokens >= 1.0 {
		g.hedgeTokens -= 1.0
		return true
	}
	return false
}

func (g *Group) creditHedgeToken() {
	g.mu.RLock()
	budget := g.raceBudget
	g.mu.RUnlock()
	g.hedgeMu.Lock()
	defer g.hedgeMu.Unlock()
	g.hedgeTokens = min(g.hedgeTokens+budget, 4.0)
}

func (g *Group) raceDelayFor(ls *leafState) time.Duration {
	g.mu.RLock()
	ewma := ls.tcp.ewmaMillis
	minDelay := g.raceMinDelay
	maxDelay := g.raceMaxDelay
	g.mu.RUnlock()
	if ewma <= 0 {
		return minDelay
	}
	d := time.Duration(ewma*1.5) * time.Millisecond
	if d < minDelay {
		return minDelay
	}
	if d > maxDelay {
		return maxDelay
	}
	return d
}

// URLTest implements adapter.URLTestGroup so Stormbird's generation candidate
// validator can verify native tier_sticky groups without hidden urltest groups.
func (g *Group) URLTest(ctx context.Context) (map[string]uint16, error) {
	g.mu.RLock()
	lazy := g.lazyTiers
	var targets []string
	if lazy {
		targets = g.lazyProbeTargetsLocked(g.now())
	}
	g.mu.RUnlock()
	if lazy {
		return g.probeTagsScoped(ctx, targets, true, "urltest_lazy")
	}
	return g.probeTagsScoped(ctx, nil, false, "urltest_full")
}

func (g *Group) PerformUpdateCheck() {}

func (g *Group) probeTags(ctx context.Context, onlyTags []string) (map[string]uint16, error) {
	return g.probeTagsScoped(ctx, onlyTags, len(onlyTags) > 0, "manual")
}

type ipCaptureDialer struct {
	N.Dialer
	group *Group
	ls    *leafState
}

func (d *ipCaptureDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err == nil && conn != nil {
		d.group.recordDialRemoteIP(d.ls, conn)
	}
	return conn, err
}

func (g *Group) runProbe(ctx context.Context, target string, ls *leafState, dialer N.Dialer) (time.Duration, error) {
	if g.probeFn != nil {
		return g.probeFn(ctx, target, dialer)
	}
	return defaultURLTestProbe(ctx, target, &ipCaptureDialer{Dialer: dialer, group: g, ls: ls})
}

func (g *Group) probeTagsScoped(ctx context.Context, onlyTags []string, scoped bool, scope string) (map[string]uint16, error) {
	if scoped && len(onlyTags) == 0 {
		return map[string]uint16{}, nil
	}
	type targetLeaf struct {
		ls      *leafState
		leafGen uint64
		dialer  N.Dialer
		release func()
	}
	type probeEntry struct {
		ls      *leafState
		leafGen uint64
		ms      uint16
	}
	g.mu.RLock()
	probeTimeout := g.probeTimeout
	probeURL := g.probeURL
	probeOwner := g.probeOwner
	probeGen := g.probePolicyGen
	pinnedExit := g.requiredExitLocked(N.NetworkTCP)
	enforcePin := !g.allowExitDeg && pinnedExit != ""
	targets := make([]targetLeaf, 0, len(g.orderedLeaves))
	for _, ls := range g.orderedLeaves {
		if scoped && !slices.Contains(onlyTags, ls.tag) {
			continue
		}
		if !supportsNetwork(ls.outbound, N.NetworkTCP) {
			continue
		}
		if enforcePin && ls.domains.Exit != pinnedExit {
			continue
		}
		if d, rel, err := acquireLeafLease(ls.outbound); err == nil {
			targets = append(targets, targetLeaf{
				ls:      ls,
				leafGen: ls.activationGen,
				dialer:  d,
				release: rel,
			})
		}
	}
	g.mu.RUnlock()

	defer func() {
		for _, t := range targets {
			if t.release != nil {
				t.release()
			}
		}
	}()

	collected := make([]probeEntry, 0, len(targets))
	var resMu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrentProbes)

	for _, t := range targets {
		t := t
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil && g.logger != nil {
					g.logger.Error("tier_sticky probe panic: ", r)
				}
			}()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			pCtx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			dur, err := g.runProbe(pCtx, probeURL, t.ls, t.dialer)
			accepted := g.applyProbeResult(t.ls, probeGen, t.leafGen, "", 0, dur, err)
			if accepted {
				g.telemetry.recordProbe(t.ls, probeOwner, scope, dur, err)
				if err == nil {
					ms := uint16(min(max(dur.Milliseconds(), 1), math.MaxUint16))
					resMu.Lock()
					collected = append(collected, probeEntry{ls: t.ls, leafGen: t.leafGen, ms: ms})
					resMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	// Revalidate batch policy generation and every entry's leaf activation
	// generation before returning results so early successes from a superseded
	// policy or replaced/rolled-back leaf are never reported as current.
	results := make(map[string]uint16, len(collected))
	g.mu.RLock()
	if g.probePolicyGen == probeGen {
		for _, e := range collected {
			if cur, ok := g.leaves[e.ls.tag]; ok && cur == e.ls && cur.activationGen == e.leafGen {
				results[e.ls.tag] = e.ms
			}
		}
	}
	g.mu.RUnlock()
	return results, nil
}

func (g *Group) clearConfirmTokenLocked(ls *leafState, confirmNet string, confirmTok uint64) {
	if ls == nil || confirmTok == 0 {
		return
	}
	h := g.healthPtr(ls, confirmNet)
	if h.confirmToken == confirmTok {
		h.confirmToken = 0
	}
}

func (g *Group) applyProbeResult(ls *leafState, probeGen, leafGen uint64, confirmNet string, confirmTok uint64, dur time.Duration, err error) bool {
	now := g.now()
	notify := false
	g.mu.Lock()
	// Clear ONLY the matching confirmation token (unrelated manual/periodic
	// probes pass confirmTok=0 and never clear an active confirmation).
	g.clearConfirmTokenLocked(ls, confirmNet, confirmTok)
	if current, ok := g.leaves[ls.tag]; !ok || current != ls || probeGen != g.probePolicyGen || leafGen != ls.activationGen {
		g.mu.Unlock()
		return false
	}
	g.tierMetricsLocked(ls.tier).recordProbe(err == nil)
	targetNet := N.NetworkTCP
	if confirmNet == N.NetworkUDP {
		targetNet = N.NetworkUDP
	}
	h := g.healthPtr(ls, targetNet)
	if err == nil {
		ms := float64(max(dur.Milliseconds(), 1))
		wasEjected := g.isEjectedLocked(ls, targetNet, now)
		h.lastProbe = dur
		if !h.hasSample {
			h.ewmaMillis = ms
			h.hasSample = true
		} else {
			h.ewmaMillis = g.ewmaAlpha*ms + (1-g.ewmaAlpha)*h.ewmaMillis
		}
		h.consecutiveFails = 0
		h.ejectedUntil = time.Time{}
		h.ejectionCount = 0
		h.lastSuccessAt = now
		clear(h.postWriteHosts)
		g.commonModeFrozen = false
		g.resetTierWakeBackoffLocked(now)
		notify = wasEjected
		g.mu.Unlock()
		if notify {
			g.notifyReferences()
		}
		return true
	}
	if errors.Is(err, context.Canceled) {
		g.mu.Unlock()
		return false
	}
	notify = g.applyFailureLocked(ls, targetNet, now, "active_probe_confirmed_failure")
	g.mu.Unlock()
	if notify {
		g.notifyReferences()
	}
	return true
}

func (g *Group) triggerBackgroundProbeLeaf(ls *leafState, confirmNet string, confirmTok uint64) {
	if ls == nil || g.runCtx == nil || g.runCtx.Err() != nil {
		if ls != nil && confirmTok != 0 {
			g.mu.Lock()
			g.clearConfirmTokenLocked(ls, confirmNet, confirmTok)
			g.mu.Unlock()
		}
		return
	}
	g.bgWg.Add(1)
	go func() {
		defer g.bgWg.Done()
		defer func() { _ = recover() }()
		g.probeLeafScoped(g.runCtx, ls, confirmNet, confirmTok, "confirm")
	}()
}

func (g *Group) probeLeafScoped(ctx context.Context, ls *leafState, confirmNet string, confirmTok uint64, scope string) {
	var (
		probeTimeout time.Duration
		probeURL     string
		probeOwner   string
		probeGen     uint64
		leafGen      uint64
		dialer       N.Dialer
		release      func()
	)
	g.mu.Lock()
	current, ok := g.leaves[ls.tag]
	if !ok || current != ls {
		g.clearConfirmTokenLocked(ls, confirmNet, confirmTok)
		g.mu.Unlock()
		return
	}
	probeTimeout = g.probeTimeout
	probeURL = g.probeURL
	probeOwner = g.probeOwner
	probeGen = g.probePolicyGen
	leafGen = ls.activationGen
	d, rel, leaseErr := acquireLeafLease(ls.outbound)
	if leaseErr != nil {
		g.clearConfirmTokenLocked(ls, confirmNet, confirmTok)
		g.mu.Unlock()
		return
	}
	dialer = d
	release = rel
	g.mu.Unlock()

	applied := false
	defer func() {
		if release != nil {
			release()
		}
		if !applied && confirmTok != 0 {
			g.mu.Lock()
			g.clearConfirmTokenLocked(ls, confirmNet, confirmTok)
			g.mu.Unlock()
		}
	}()

	pCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	dur, err := g.runProbe(pCtx, probeURL, ls, dialer)
	accepted := g.applyProbeResult(ls, probeGen, leafGen, confirmNet, confirmTok, dur, err)
	applied = true
	if accepted {
		g.telemetry.recordProbe(ls, probeOwner, scope, dur, err)
	}
}

func (g *Group) triggerBackgroundProbe(tag string) {
	if tag == "" {
		g.triggerBackgroundProbeTags(nil, "confirm")
		return
	}
	g.triggerBackgroundProbeTags([]string{tag}, "confirm")
}

func (g *Group) triggerBackgroundProbeTags(only []string, scope string) {
	if g.runCtx == nil || g.runCtx.Err() != nil {
		return
	}
	cloned := slices.Clone(only)
	g.bgWg.Add(1)
	go func() {
		defer g.bgWg.Done()
		defer func() { _ = recover() }()
		_, _ = g.probeTagsScoped(g.runCtx, cloned, len(cloned) > 0, scope)
	}()
}

// lazyProbeTargetsLocked returns only the active tier (plus any higher-priority
// tiers eligible for recovery) when active-tier leaves are healthy, avoiding
// periodic background probing of lower-priority fallback tiers.
func (g *Group) lazyProbeTargetsLocked(now time.Time) []string {
	if len(g.orderedLeaves) == 0 {
		return nil
	}
	pinnedExit := g.requiredExitLocked(N.NetworkTCP)
	matchesPin := func(ls *leafState) bool {
		return supportsNetwork(ls.outbound, N.NetworkTCP) && (pinnedExit == "" || ls.domains.Exit == pinnedExit)
	}
	activeTier := math.MaxInt
	if g.selectedTCP != nil && matchesPin(g.selectedTCP) && !g.isEjectedLocked(g.selectedTCP, N.NetworkTCP, now) {
		activeTier = g.selectedTCP.tier
	} else {
		for _, ls := range g.orderedLeaves {
			if !matchesPin(ls) {
				continue
			}
			if !g.isEjectedLocked(ls, N.NetworkTCP, now) && ls.tier < activeTier {
				activeTier = ls.tier
			}
		}
	}
	if activeTier == math.MaxInt {
		// Every permitted leaf is currently ejected: probe the lowest permitted tier to recover.
		for _, ls := range g.orderedLeaves {
			if matchesPin(ls) && ls.tier < activeTier {
				activeTier = ls.tier
			}
		}
	}
	if activeTier == math.MaxInt {
		return nil
	}
	tags := make([]string, 0, len(g.orderedLeaves))
	for _, ls := range g.orderedLeaves {
		if !matchesPin(ls) {
			continue
		}
		if ls.tier == activeTier {
			tags = append(tags, ls.tag)
		} else if ls.tier < activeTier && !g.isEjectedLocked(ls, N.NetworkTCP, now) {
			// Higher-priority tier whose ejection expired: re-probe for recovery.
			tags = append(tags, ls.tag)
		}
	}
	return tags
}

const (
	tierWakeMinInterval = time.Second
	tierWakeMaxInterval = 15 * time.Second
)

type tierWakeKey struct {
	network string
	tier    int
}

// tierWakeState coalesces fallback-tier wake-up probes for one target tier.
type tierWakeState struct {
	inFlight bool
	interval time.Duration
	nextAt   time.Time
}

// wakeNextTierLocked probes the next fallback tier. Every failing leaf asks
// for the same wake-up, so without a bound one uplink outage multiplies probes
// at each tier. At most one round per target tier runs at a time, and rounds
// back off until any probe succeeds.
func (g *Group) wakeNextTierLocked(failedTier int, network string, now time.Time) {
	tags := g.nextTierWakeupLocked(failedTier, network, now)
	if len(tags) == 0 || g.runCtx == nil || g.runCtx.Err() != nil {
		return
	}
	// Results of rounds started for an earlier membership are discarded, so
	// those rounds must not hold back the current one.
	if g.tierWakes == nil || g.tierWakesRevision != g.membershipRevision {
		g.tierWakes = make(map[tierWakeKey]*tierWakeState)
		g.tierWakesRevision = g.membershipRevision
	}
	key := tierWakeKey{network: network, tier: g.leaves[tags[0]].tier}
	wake := g.tierWakes[key]
	if wake == nil {
		wake = &tierWakeState{interval: tierWakeMinInterval}
		g.tierWakes[key] = wake
	}
	if wake.inFlight || now.Before(wake.nextAt) {
		return
	}
	wake.inFlight = true
	wake.nextAt = now.Add(wake.interval)
	wake.interval = min(wake.interval*2, tierWakeMaxInterval)
	g.bgWg.Add(1)
	go func() {
		defer g.bgWg.Done()
		defer func() {
			_ = recover()
			g.mu.Lock()
			wake.inFlight = false
			g.mu.Unlock()
		}()
		_, _ = g.probeTagsScoped(g.runCtx, tags, true, "tier_wakeup")
	}()
}

// resetTierWakeBackoffLocked restores prompt wake-ups after a successful probe
// or an interface change. Rounds still running keep their single-flight guard.
func (g *Group) resetTierWakeBackoffLocked(now time.Time) {
	for _, wake := range g.tierWakes {
		wake.interval = tierWakeMinInterval
		if earliest := now.Add(tierWakeMinInterval); earliest.Before(wake.nextAt) {
			wake.nextAt = earliest
		}
	}
}

// nextTierWakeupLocked returns the next lower-priority tier tags when every
// leaf in failedTier is currently ejected. Tiers with a usable leaf come first;
// when all are ejected, the nearest one is probed so it can recover early.
func (g *Group) nextTierWakeupLocked(failedTier int, network string, now time.Time) []string {
	pinnedExit := g.requiredExitLocked(network)
	matches := func(ls *leafState) bool {
		return supportsNetwork(ls.outbound, network) && (pinnedExit == "" || ls.domains.Exit == pinnedExit)
	}
	nextTier, nearestEjected := math.MaxInt, math.MaxInt
	for _, ls := range g.orderedLeaves {
		if !matches(ls) {
			continue
		}
		ejected := g.isEjectedLocked(ls, network, now)
		switch {
		case ls.tier == failedTier && !ejected:
			return nil
		case ls.tier > failedTier && ejected:
			nearestEjected = min(nearestEjected, ls.tier)
		case ls.tier > failedTier:
			nextTier = min(nextTier, ls.tier)
		}
	}
	if nextTier == math.MaxInt {
		nextTier = nearestEjected
	}
	if nextTier == math.MaxInt {
		return nil
	}
	tags := make([]string, 0, 4)
	for _, ls := range g.orderedLeaves {
		if ls.tier == nextTier && matches(ls) {
			tags = append(tags, ls.tag)
		}
	}
	return tags
}

func (g *Group) wakeProbeLoop() {
	if g.probeWake != nil {
		select {
		case g.probeWake <- struct{}{}:
		default:
		}
	}
}

func (g *Group) probeLoop() {
	defer g.bgWg.Done()
	defer func() { _ = recover() }()
	lastFull := time.Time{}
	for {
		g.mu.RLock()
		probeInterval := g.probeInterval
		idleTimeout := g.idleTimeout
		fullRankInt := g.fullRankInt
		lazyTiers := g.lazyTiers
		g.mu.RUnlock()
		// ±25% randomized jitter avoids periodic GFW probe fingerprints.
		jittered := time.Duration(float64(probeInterval) * (0.75 + rand.Float64()*0.50))
		timer := time.NewTimer(jittered)
		select {
		case <-g.runCtx.Done():
			timer.Stop()
			return
		case <-g.probeWake:
			timer.Stop()
			continue
		case <-timer.C:
		}
		// Pause background probes while idle (matching upstream URLTest idle_timeout).
		if time.Since(time.Unix(0, g.lastActive.Load())) > idleTimeout {
			continue
		}
		now := g.now()
		if lastFull.IsZero() || now.Sub(lastFull) >= fullRankInt {
			if lazyTiers {
				g.mu.RLock()
				targets := g.lazyProbeTargetsLocked(now)
				g.mu.RUnlock()
				_, _ = g.probeTagsScoped(g.runCtx, targets, true, "active_tier_lazy")
			} else {
				_, _ = g.probeTagsScoped(g.runCtx, nil, false, "full_rank")
			}
			lastFull = now
		} else {
			g.mu.RLock()
			active := g.selectedTagLocked(N.NetworkTCP)
			g.mu.RUnlock()
			if active != "" {
				_, _ = g.probeTagsScoped(g.runCtx, []string{active}, true, "active_only")
			}
		}
	}
}

// Snapshot returns a credential-free read-only view of the group's live state.
func (g *Group) Snapshot() GroupSnapshot {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.snapshotLocked()
}

func normalizeMetricsTier(tier int) int {
	if tier >= 0 && tier <= 4 {
		return tier
	}
	return -1
}

func finiteScore(v float64) float64 {
	if math.IsInf(v, 0) || math.IsNaN(v) {
		return -1
	}
	return v
}

func (g *Group) tierMetricsLocked(tier int) *tierMetricCounters {
	if g.tierMetrics == nil {
		g.tierMetrics = make(map[int]*tierMetricCounters)
	}
	key := normalizeMetricsTier(tier)
	c := g.tierMetrics[key]
	if c == nil {
		c = &tierMetricCounters{}
		g.tierMetrics[key] = c
	}
	return c
}

func (c *tierMetricCounters) recordProbe(ok bool) {
	if ok {
		c.probeOK++
	} else {
		c.probeErr++
	}
}

func (g *Group) recordFlowMetrics(ls *leafState, ok bool, snap tcpinfo.Snapshot, hasTCPInfoAttempt bool, fromMux bool) {
	if ls == nil {
		return
	}
	refsChanged := false
	g.mu.Lock()
	c := g.tierMetricsLocked(ls.tier)
	if ok {
		c.flowsOK++
	} else {
		c.flowsErr++
	}
	if snap.RemoteIP.IsValid() {
		if current, exists := g.leaves[ls.tag]; exists && current == ls && ls.lastRemoteIP != snap.RemoteIP {
			beforeRefs := g.referencesLocked()
			ls.lastRemoteIP = snap.RemoteIP
			refsChanged = !slices.Equal(beforeRefs, g.referencesLocked())
		}
	}
	if hasTCPInfoAttempt {
		if snap.Valid {
			c.tcpInfoOK++
			if fromMux {
				c.tcpRetransTotal += uint64(snap.Retransmits)
			} else {
				c.tcpRetransTotal += uint64(snap.TotalRetrans)
			}
			if snap.RTT > 0 {
				ms := float64(snap.RTT) / float64(time.Millisecond)
				c.tcpRTTSumMs += ms
				c.tcpRTTCount++
				for i, bound := range TCPRTTBucketBoundsMs {
					if ms <= bound {
						c.tcpRTTBuckets[i]++
					}
				}
			}
		} else {
			c.tcpInfoUnavail++
		}
	}
	g.mu.Unlock()
	if refsChanged {
		g.notifyReferences()
	}
}

func (g *Group) recordDialRemoteIP(ls *leafState, conn net.Conn) {
	if ls == nil || conn == nil {
		return
	}
	ip := tcpinfo.Read(conn).RemoteIP
	if !ip.IsValid() && ls.outbound != nil {
		if ci, ok := ls.outbound.(tcpinfo.CarrierInspector); ok {
			if ips := ci.ActiveCarrierRemoteIPs(); len(ips) > 0 {
				ip = ips[0]
			}
		}
	}
	if !ip.IsValid() {
		return
	}
	refsChanged := false
	g.mu.Lock()
	if current, exists := g.leaves[ls.tag]; exists && current == ls && ls.lastRemoteIP != ip {
		beforeRefs := g.referencesLocked()
		ls.lastRemoteIP = ip
		refsChanged = !slices.Equal(beforeRefs, g.referencesLocked())
	}
	g.mu.Unlock()
	if refsChanged {
		g.notifyReferences()
	}
}

func (g *Group) snapshotLocked() GroupSnapshot {
	now := g.now()
	var telStats *telemetry.StoreStats
	var telStoreName string
	if g.telemetry != nil {
		telStats, telStoreName = g.telemetry.stats()
	}
	snap := GroupSnapshot{
		Tag:                   g.Tag(),
		DispatchMode:          g.dispatchMode,
		RequiredExit:          g.requiredExit,
		AllowExitDegradation:  g.allowExitDeg,
		SelectedTCP:           g.selectedTagLocked(N.NetworkTCP),
		SelectedUDP:           g.selectedTagLocked(N.NetworkUDP),
		CommonModeFrozen:      g.commonModeFrozen,
		HedgeAttempts:         g.hedgeAttempts.Load(),
		HedgeWins:             g.hedgeWins.Load(),
		ExitPinnedUnavailable: g.exitPinnedUnavailable.Load(),
		ResolvedIPOverlaps:    g.resolvedIPOverlaps.Load(),
		Stickiness:            g.stickyTotals,
		Telemetry:             telStats,
		TelemetryStoreName:    telStoreName,
		Leaves:                make([]LeafSnapshot, 0, len(g.orderedLeaves)),
		RecentHistory:         slices.Clone(g.history),
	}
	for _, ls := range g.orderedLeaves {
		var ejected *time.Time
		if !ls.tcp.ejectedUntil.IsZero() && now.Before(ls.tcp.ejectedUntil) {
			t := ls.tcp.ejectedUntil
			ejected = &t
		}
		snap.Leaves = append(snap.Leaves, LeafSnapshot{
			Tag:                 ls.tag,
			Tier:                ls.tier,
			EntryDomain:         ls.domains.Entry,
			ExitDomain:          ls.domains.Exit,
			CarrierDomain:       ls.domains.Carrier,
			Score:               finiteScore(g.scoreLocked(ls, N.NetworkTCP, now)),
			EWMAMillis:          ls.tcp.ewmaMillis,
			DeliveryKbps:        ls.tcp.deliveryKbps,
			RetransRate:         ls.tcp.retransPenalty,
			Inflight:            ls.inflight.Load(),
			ActiveCarriers:      leafActiveCarriers(ls.outbound),
			ConsecutiveFailures: ls.tcp.consecutiveFails,
			EjectedUntil:        ejected,
			ActiveTCP:           g.selectedTCP != nil && g.selectedTCP.tag == ls.tag,
			ActiveUDP:           g.selectedUDP != nil && g.selectedUDP.tag == ls.tag,
			LastProbe:           ls.tcp.lastProbe,
		})
	}
	tierCarriers := make(map[int]int, 4)
	tierSet := make(map[int]struct{}, 4)
	for _, ls := range snap.Leaves {
		nt := normalizeMetricsTier(ls.Tier)
		tierSet[nt] = struct{}{}
		tierCarriers[nt] += ls.ActiveCarriers
	}
	for tier := range g.tierMetrics {
		tierSet[tier] = struct{}{}
	}
	tiers := make([]int, 0, len(tierSet))
	for tier := range tierSet {
		tiers = append(tiers, tier)
	}
	slices.Sort(tiers)
	snap.TierMetrics = make([]TierMetricsSnapshot, 0, len(tiers))
	for _, tier := range tiers {
		ms := TierMetricsSnapshot{
			Tier:           tier,
			ActiveCarriers: tierCarriers[tier],
			TCPRTTBuckets:  make([]uint64, len(TCPRTTBucketBoundsMs)),
		}
		if c := g.tierMetrics[tier]; c != nil {
			ms.FlowsOK = c.flowsOK
			ms.FlowsErr = c.flowsErr
			ms.TCPInfoOK = c.tcpInfoOK
			ms.TCPInfoUnavail = c.tcpInfoUnavail
			ms.TCPRetransTotal = c.tcpRetransTotal
			copy(ms.TCPRTTBuckets, c.tcpRTTBuckets[:])
			ms.TCPRTTSumMs = c.tcpRTTSumMs
			ms.TCPRTTCount = c.tcpRTTCount
			ms.ProbeOK = c.probeOK
			ms.ProbeErr = c.probeErr
		}
		snap.TierMetrics = append(snap.TierMetrics, ms)
	}
	return snap
}

// Direct DialContext/ListenPacket for nested/detour callers.
func (g *Group) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	member, release, err := g.SelectForRoute(network, adapter.InboundContext{Destination: destination})
	if err != nil {
		return nil, err
	}
	conn, err := member.DialContext(ctx, network, destination)
	if err != nil {
		release()
		return nil, err
	}
	return &leasedConn{ExtendedConn: bufio.NewExtendedConn(conn), release: release}, nil
}

func (g *Group) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	member, release, err := g.SelectForRoute(N.NetworkUDP, adapter.InboundContext{Destination: destination})
	if err != nil {
		return nil, err
	}
	pconn, err := member.ListenPacket(ctx, destination)
	if err != nil {
		release()
		return nil, err
	}
	return &leasedPacketConn{PacketConn: pconn, release: release}, nil
}

// routedLeafOutbound preserves the concrete leaf's Tag() and Network() while
// observing entry-stage dials, passive TCP_INFO/throughput, and optional
// payload-free staggered racing strictly before any application write.
type routedLeafOutbound struct {
	group       *Group
	primary     *leafState
	primaryDial N.Dialer
	racer       *leafState
	racerDial   N.Dialer
	destHost    string
	network     string
}

func (r *routedLeafOutbound) Type() string           { return r.primary.outbound.Type() }
func (r *routedLeafOutbound) Tag() string            { return r.primary.tag }
func (r *routedLeafOutbound) Network() []string      { return r.primary.outbound.Network() }
func (r *routedLeafOutbound) Dependencies() []string { return r.primary.outbound.Dependencies() }

func (r *routedLeafOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	r.group.creditHedgeToken()
	if r.racer == nil || r.racerDial == nil || N.NetworkName(network) != N.NetworkTCP || !r.group.tryConsumeHedgeToken() {
		return r.dialSingle(ctx, r.primary, r.primaryDial, network, destination)
	}
	return r.dialStaggeredRace(ctx, network, destination)
}

// verifyPinnedAttemptEligible revalidates strict exit-pin eligibility right
// before admitting a dial or delayed race leg so a leaf ejected after
// SelectForRoute can never start a fresh attempt.
func (g *Group) verifyPinnedAttemptEligible(ls *leafState, network string) error {
	if ls == nil {
		return ErrExitPinnedUnavailable
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.allowExitDeg {
		return nil
	}
	pinned := g.requiredExitLocked(network)
	if pinned == "" {
		return nil
	}
	cur, ok := g.leaves[ls.tag]
	if !ok || cur != ls || ls.domains.Exit != pinned || !supportsNetwork(ls.outbound, network) || g.isEjectedLocked(ls, network, g.now()) {
		g.exitPinnedUnavailable.Add(1)
		return fmt.Errorf("%w: group=%s required_exit=%s network=%s", ErrExitPinnedUnavailable, g.Tag(), pinned, network)
	}
	return nil
}

func (r *routedLeafOutbound) dialSingle(ctx context.Context, ls *leafState, dialer N.Dialer, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := r.group.verifyPinnedAttemptEligible(ls, network); err != nil {
		return nil, err
	}
	ls.inflight.adjust(r.destHost, 1)
	start := time.Now()
	conn, err := dialer.DialContext(ctx, network, destination)
	dur := time.Since(start)
	r.group.recordEntryDialResult(ls, network, dur, err)
	if err != nil {
		ls.inflight.adjust(r.destHost, -1)
		r.group.recordFlowMetrics(ls, false, tcpinfo.Snapshot{}, false, false)
		r.group.telemetry.recordFlow(flowTelemetry{
			leaf: ls, network: network, destHost: r.destHost,
			dialDur: dur, duration: dur, errStage: "entry_dial", errMsg: err.Error(),
		})
		return nil, err
	}
	r.group.recordDialRemoteIP(ls, conn)
	return newObservedLeafConn(r.group, ls, network, r.destHost, conn, dur, false, false), nil
}

// dialStaggeredRace runs ONLY during payload-free dial setup. The first
// successful connection is atomically handed to the caller; the loser is closed
// immediately without ever receiving any application bytes (strict at-most-once).
func (r *routedLeafOutbound) dialStaggeredRace(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := r.group.verifyPinnedAttemptEligible(r.primary, network); err != nil {
		if r.racer != nil && r.racerDial != nil && r.group.verifyPinnedAttemptEligible(r.racer, network) == nil {
			return r.dialSingle(ctx, r.racer, r.racerDial, network, destination)
		}
		return nil, err
	}
	type dialRes struct {
		ls   *leafState
		conn net.Conn
		dur  time.Duration
		err  error
		race bool
	}
	raceCtx, cancelRace := context.WithCancel(ctx)
	results := make(chan dialRes, 2)

	r.primary.inflight.adjust(r.destHost, 1)
	go func() {
		t0 := time.Now()
		c, err := r.primaryDial.DialContext(raceCtx, network, destination)
		results <- dialRes{ls: r.primary, conn: c, dur: time.Since(t0), err: err, race: false}
	}()

	stagger := r.group.raceDelayFor(r.primary)
	timer := time.NewTimer(stagger)
	launchedRacer := false
	racerBlocked := false
	launchRacer := func() {
		if launchedRacer || racerBlocked {
			return
		}
		if r.group.verifyPinnedAttemptEligible(r.racer, network) != nil {
			racerBlocked = true
			return
		}
		launchedRacer = true
		r.group.hedgeAttempts.Add(1)
		r.racer.inflight.adjust(r.destHost, 1)
		go func() {
			t0 := time.Now()
			c, err := r.racerDial.DialContext(raceCtx, network, destination)
			results <- dialRes{ls: r.racer, conn: c, dur: time.Since(t0), err: err, race: true}
		}()
	}

	drainRemaining := func(expected, done int) {
		if done >= expected {
			return
		}
		go func() {
			for done < expected {
				loser := <-results
				done++
				loser.ls.inflight.adjust(r.destHost, -1)
				if loser.conn != nil {
					r.group.recordDialRemoteIP(loser.ls, loser.conn)
					_ = loser.conn.Close()
				}
			}
		}()
	}

	var firstErr error
	completed := 0
	for {
		var timerCh <-chan time.Time
		if !launchedRacer && !racerBlocked {
			timerCh = timer.C
		}
		select {
		case <-ctx.Done():
			timer.Stop()
			cancelRace()
			drainRemaining(boolToInt(launchedRacer)+1, completed)
			return nil, ctx.Err()
		case <-timerCh:
			launchRacer()
		case res := <-results:
			completed++
			if res.err == nil {
				timer.Stop()
				cancelRace()
				if res.race {
					r.group.hedgeWins.Add(1)
				}
				r.group.recordEntryDialResult(res.ls, network, res.dur, nil)
				drainRemaining(boolToInt(launchedRacer)+1, completed)
				r.group.recordDialRemoteIP(res.ls, res.conn)
				return newObservedLeafConn(r.group, res.ls, network, r.destHost, res.conn, res.dur, launchedRacer, res.race), nil
			}
			res.ls.inflight.adjust(r.destHost, -1)
			r.group.recordEntryDialResult(res.ls, network, res.dur, res.err)
			if errors.Is(res.err, ErrExitPinnedUnavailable) {
				// Terminal exit-pin denial from a detoured leg must NEVER
				// trigger sibling fallback.
				timer.Stop()
				cancelRace()
				drainRemaining(boolToInt(launchedRacer)+1, completed)
				r.group.recordFlowMetrics(r.primary, false, tcpinfo.Snapshot{}, false, false)
				return nil, res.err
			}
			if firstErr == nil {
				firstErr = res.err
			}
			if !launchedRacer && !racerBlocked {
				timer.Stop()
				launchRacer()
				if launchedRacer {
					continue
				}
			}
			expected := boolToInt(launchedRacer) + 1
			if completed >= expected {
				cancelRace()
				r.group.recordFlowMetrics(r.primary, false, tcpinfo.Snapshot{}, false, false)
				return nil, firstErr
			}
		}
	}
}

func (r *routedLeafOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if err := r.group.verifyPinnedAttemptEligible(r.primary, N.NetworkUDP); err != nil {
		return nil, err
	}
	r.primary.inflight.adjust(r.destHost, 1)
	start := time.Now()
	pconn, err := r.primaryDial.ListenPacket(ctx, destination)
	dur := time.Since(start)
	r.group.recordEntryDialResult(r.primary, N.NetworkUDP, dur, err)
	if err != nil {
		r.primary.inflight.adjust(r.destHost, -1)
		r.group.recordFlowMetrics(r.primary, false, tcpinfo.Snapshot{}, false, false)
		r.group.telemetry.recordFlow(flowTelemetry{
			leaf: r.primary, network: N.NetworkUDP, destHost: r.destHost,
			dialDur: dur, duration: dur, errStage: "entry_dial", errMsg: err.Error(),
		})
		return nil, err
	}
	r.group.recordFlowMetrics(r.primary, true, tcpinfo.Snapshot{}, false, false)
	return &observedPacketConn{
		NetPacketConn: bufio.NewPacketConn(pconn),
		raw:           pconn,
		group:         r.group,
		ls:            r.primary,
		destHost:      r.destHost,
	}, nil
}

func isAttributablePacketError(err error) bool {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return true
}

type observedPacketConn struct {
	N.NetPacketConn
	raw       net.PacketConn
	group     *Group
	ls        *leafState
	destHost  string
	errOnce   sync.Once
	closeOnce sync.Once
}

func (c *observedPacketConn) FrontHeadroom() int { return N.CalculateFrontHeadroom(c.NetPacketConn) }
func (c *observedPacketConn) RearHeadroom() int  { return N.CalculateRearHeadroom(c.NetPacketConn) }

func (c *observedPacketConn) observePacketErr(err error) {
	if !isAttributablePacketError(err) || c.group == nil || c.ls == nil {
		return
	}
	c.errOnce.Do(func() {
		c.group.recordEntryDialResult(c.ls, N.NetworkUDP, 0, err)
	})
}

func (c *observedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.NetPacketConn.ReadFrom(p)
	if err != nil {
		c.observePacketErr(err)
	}
	return n, addr, err
}

func (c *observedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.NetPacketConn.WriteTo(p, addr)
	if err != nil {
		c.observePacketErr(err)
	}
	return n, err
}

func (c *observedPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	dest, err := c.NetPacketConn.ReadPacket(buffer)
	if err != nil {
		c.observePacketErr(err)
	}
	return dest, err
}

func (c *observedPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	err := c.NetPacketConn.WritePacket(buffer, destination)
	if err != nil {
		c.observePacketErr(err)
	}
	return err
}

func (c *observedPacketConn) Upstream() any {
	return c.raw
}

func (c *observedPacketConn) Close() error {
	c.closeOnce.Do(func() { c.ls.inflight.adjust(c.destHost, -1) })
	return c.NetPacketConn.Close()
}

// observedLeafConn preserves framing headroom and NeedHandshakeForWrite/Read so
// early-data and server-first protocols work identically to upstream sing-box.
type observedLeafConn struct {
	N.ExtendedConn
	raw          net.Conn
	group        *Group
	ls           *leafState
	network      string
	destHost     string
	startedAt    time.Time
	dialDur      time.Duration
	hedged       bool
	hedgeWon     bool
	bytesRead    atomic.Int64
	bytesWritten atomic.Int64
	firstWriteNs atomic.Int64
	ttfbNs       atomic.Int64
	ttfbRecorded atomic.Bool
	errStage     atomic.Value
	errMsg       atomic.Value
	errOnce      sync.Once
	closeOnce    sync.Once
}

func newObservedLeafConn(g *Group, ls *leafState, network, destHost string, conn net.Conn, dialDur time.Duration, hedged, hedgeWon bool) *observedLeafConn {
	return &observedLeafConn{
		ExtendedConn: bufio.NewExtendedConn(conn),
		raw:          conn,
		group:        g,
		ls:           ls,
		network:      network,
		destHost:     destHost,
		startedAt:    time.Now(),
		dialDur:      dialDur,
		hedged:       hedged,
		hedgeWon:     hedgeWon,
	}
}

func (c *observedLeafConn) FrontHeadroom() int { return N.CalculateFrontHeadroom(c.ExtendedConn) }
func (c *observedLeafConn) RearHeadroom() int  { return N.CalculateRearHeadroom(c.ExtendedConn) }
func (c *observedLeafConn) NeedHandshakeForWrite() bool {
	return N.NeedHandshakeForWrite(c.ExtendedConn)
}
func (c *observedLeafConn) NeedHandshakeForRead() bool { return N.NeedHandshakeForRead(c.ExtendedConn) }
func (c *observedLeafConn) NeedAdditionalReadDeadline() bool {
	if d, ok := c.raw.(interface{ NeedAdditionalReadDeadline() bool }); ok {
		return d.NeedAdditionalReadDeadline()
	}
	return false
}
func (c *observedLeafConn) CloseWrite() error { return N.CloseWrite(c.raw) }
func (c *observedLeafConn) Upstream() any     { return c.raw }

func (c *observedLeafConn) markFirstWrite() {
	if c.firstWriteNs.Load() == 0 {
		c.firstWriteNs.CompareAndSwap(0, time.Now().UnixNano())
	}
}

func (c *observedLeafConn) observeFirstRead() {
	if c.ttfbRecorded.Load() {
		return
	}
	if c.ttfbRecorded.CompareAndSwap(false, true) {
		if w := c.firstWriteNs.Load(); w > 0 {
			ttfb := time.Since(time.Unix(0, w))
			c.ttfbNs.Store(int64(ttfb))
			c.group.recordPassiveTTFB(c.ls, c.network, ttfb)
		}
	}
}

func (c *observedLeafConn) Read(p []byte) (int, error) {
	n, err := c.ExtendedConn.Read(p)
	if n > 0 {
		c.observeFirstRead()
		c.bytesRead.Add(int64(n))
	}
	if err != nil {
		c.observeErr(err)
	}
	return n, err
}

func (c *observedLeafConn) ReadBuffer(b *buf.Buffer) error {
	before := b.Len()
	err := c.ExtendedConn.ReadBuffer(b)
	if delta := b.Len() - before; delta > 0 {
		c.observeFirstRead()
		c.bytesRead.Add(int64(delta))
	}
	if err != nil {
		c.observeErr(err)
	}
	return err
}

func (c *observedLeafConn) Write(p []byte) (int, error) {
	c.markFirstWrite()
	n, err := c.ExtendedConn.Write(p)
	if n > 0 {
		c.bytesWritten.Add(int64(n))
	}
	if err != nil {
		c.observeErr(err)
	}
	return n, err
}

func (c *observedLeafConn) WriteBuffer(b *buf.Buffer) error {
	c.markFirstWrite()
	before := b.Len()
	err := c.ExtendedConn.WriteBuffer(b)
	if err == nil && before > 0 {
		c.bytesWritten.Add(int64(before))
	}
	if err != nil {
		c.observeErr(err)
	}
	return err
}

func (c *observedLeafConn) observeErr(err error) {
	if err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) {
		return
	}
	c.errOnce.Do(func() {
		stage := "post_write"
		if errors.Is(err, mux.ErrStreamOpenTimeout) && c.bytesRead.Load() == 0 {
			// A mux stream that got nothing back, not even after a replay
			// onto another carrier: a leaf failure signal, confirmed across
			// destinations like any other post-write failure.
			stage = "mux_open_timeout"
		}
		c.errStage.Store(stage)
		c.errMsg.Store(err.Error())
		c.group.recordPostWriteError(c.ls, c.network, c.destHost, err)
	})
}

func (c *observedLeafConn) Close() error {
	c.closeOnce.Do(func() {
		dur := time.Since(c.startedAt)
		snap := tcpinfo.Read(c.raw)
		activeCarriers := 0
		fromMux := false
		if !snap.Valid && c.ls != nil {
			if cp, ok := c.ls.outbound.(tcpinfo.CarrierProvider); ok {
				snap, activeCarriers = cp.CarrierTCPInfo()
				fromMux = true
			}
		}
		rx := c.bytesRead.Load()
		c.group.recordPassiveTransport(c.ls, c.network, snap, rx, dur)
		errStage, _ := c.errStage.Load().(string)
		errMsg, _ := c.errMsg.Load().(string)
		c.group.recordFlowMetrics(c.ls, errStage == "", snap, true, fromMux)
		c.group.telemetry.recordFlow(flowTelemetry{
			leaf:           c.ls,
			network:        c.network,
			destHost:       c.destHost,
			dialDur:        c.dialDur,
			warmMux:        c.dialDur < 15*time.Millisecond,
			ttfb:           time.Duration(c.ttfbNs.Load()),
			duration:       dur,
			bytesRx:        rx,
			bytesTx:        c.bytesWritten.Load(),
			hedged:         c.hedged,
			hedgeWon:       c.hedgeWon,
			errStage:       errStage,
			errMsg:         errMsg,
			tcpSnap:        snap,
			activeCarriers: activeCarriers,
		})
		c.ls.inflight.adjust(c.destHost, -1)
	})
	return c.ExtendedConn.Close()
}

type leasedConn struct {
	N.ExtendedConn
	release   func()
	closeOnce sync.Once
}

func (c *leasedConn) FrontHeadroom() int          { return N.CalculateFrontHeadroom(c.ExtendedConn) }
func (c *leasedConn) RearHeadroom() int           { return N.CalculateRearHeadroom(c.ExtendedConn) }
func (c *leasedConn) NeedHandshakeForWrite() bool { return N.NeedHandshakeForWrite(c.ExtendedConn) }
func (c *leasedConn) NeedHandshakeForRead() bool  { return N.NeedHandshakeForRead(c.ExtendedConn) }
func (c *leasedConn) Close() error {
	c.closeOnce.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return c.ExtendedConn.Close()
}

type leasedPacketConn struct {
	net.PacketConn
	release   func()
	closeOnce sync.Once
}

func (c *leasedPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return c.PacketConn.Close()
}

func supportsNetwork(out adapter.Outbound, network string) bool {
	return common.Contains(out.Network(), N.NetworkName(network))
}

func destinationKey(md adapter.InboundContext) string {
	if md.Domain != "" {
		return md.Domain
	}
	if md.Destination.IsFqdn() {
		return md.Destination.Fqdn
	}
	if md.Destination.Addr.IsValid() {
		return md.Destination.Addr.String()
	}
	return ""
}

func orDefaultString(v, d string) string {
	if v != "" {
		return v
	}
	return d
}

func orDefaultDuration(v, d time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return d
}

func orDefaultFloat(v, d float64) float64 {
	if v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0) {
		return v
	}
	return d
}

func orDefaultInt(v, d int) int {
	if v > 0 {
		return v
	}
	return d
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func leafActiveCarriers(out adapter.Outbound) int {
	if out == nil {
		return 0
	}
	if ci, ok := out.(tcpinfo.CarrierInspector); ok {
		return ci.ActiveCarrierCount()
	}
	return 0
}
