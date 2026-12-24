// Package abtest implements an additive, 100% backward-compatible sing-box
// outbound group ("ab_test") for live multi-config A/B testing with:
//   - weighted multi-arm traffic splitting (control + N treatment arms),
//   - deterministic or sticky bucketing (by_destination, by_connection),
//   - per-arm passive TTFB / error-rate / throughput observation,
//   - automatic circuit-breaker rollback of regressing treatment arms back to control,
//   - full adapter.Referrer retention across active arms (keeping warm mux sessions alive),
//   - Clio-compatible per-arm metric_rollup, ab_flow_sample, and ab_auto_rollback telemetry.
package abtest

import (
	"context"
	"errors"
	"hash/fnv"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/extension/stormbird/tcpinfo"
	"github.com/sagernet/sing-box/extension/stormbird/telemetry"
	"github.com/sagernet/sing-box/extension/stormbird/tiersticky"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	TypeABTest = "ab_test"

	defaultRollupInterval = 60 * time.Second
	defaultSampleRate     = 0.10
	defaultGuardMinFlows  = 20
	defaultGuardMaxErr    = 0.15 // 15% error rate triggers auto-drain to control
	defaultGuardTTFBMult  = 2.0  // >2.0x control TTFB triggers auto-drain to control
	defaultRollbackCool   = 15 * time.Minute
	maxRollupSamples      = 512
	maxDestTTFBEntries    = 256
	destSampleTTL         = 5 * time.Minute
	minPairedDests        = 3
	maxTotalArmWeight     = math.MaxInt32
	maxNestedSelectRetry  = 4
)

func Register(registry *outbound.Registry) {
	outbound.Register[Options](registry, TypeABTest, New)
}

type ArmOptions struct {
	Name     string `json:"name"`
	Outbound string `json:"outbound"`
	Weight   int    `json:"weight"`
}

type GuardrailOptions struct {
	Enabled          *bool              `json:"enabled,omitempty"`
	MinFlows         int                `json:"min_flows,omitempty"`
	MaxErrorRate     float64            `json:"max_error_rate,omitempty"`
	CommonModeMargin float64            `json:"common_mode_margin,omitempty"`
	MaxTTFBRatio     float64            `json:"max_ttfb_ratio,omitempty"`
	RollbackCooloff  badoption.Duration `json:"rollback_cooloff,omitempty"`
}

type TelemetryOptions struct {
	Dir              string             `json:"dir,omitempty"`
	Retain           badoption.Duration `json:"retain,omitempty"`
	RotateInterval   badoption.Duration `json:"rotate_interval,omitempty"`
	SegmentBytes     uint64             `json:"segment_bytes,omitempty"`
	MaxBytes         uint64             `json:"max_bytes,omitempty"`
	ZstdLevel        int                `json:"zstd_level,omitempty"`
	RollupInterval   badoption.Duration `json:"rollup_interval,omitempty"`
	SampleRate       float64            `json:"sample_rate,omitempty"`
	MaxBytesPerSec   uint64             `json:"max_bytes_per_sec,omitempty"`
	MaxRecordsPerSec uint64             `json:"max_records_per_sec,omitempty"`

	OTLP *telemetry.OTLPOptions `json:"otlp,omitempty"`
}

// Equal compares by value, which == does not do for OTLP.
func (o TelemetryOptions) Equal(other TelemetryOptions) bool {
	same := telemetry.EqualOTLP(o.OTLP, other.OTLP)
	o.OTLP, other.OTLP = nil, nil
	return same && o == other
}

// Options configures an additive "ab_test" outbound group.
type Options struct {
	ExperimentID string           `json:"experiment_id"`
	ControlArm   string           `json:"control_arm,omitempty"`  // defaults to first arm (catastrophic fallback)
	BaselineArm  string           `json:"baseline_arm,omitempty"` // defaults to control_arm (paired latency baseline)
	BucketBy     string           `json:"bucket_by,omitempty"`    // "destination" (default) or "connection"
	Salt         string           `json:"salt,omitempty"`
	Arms         []ArmOptions     `json:"arms"`
	Guardrail    GuardrailOptions `json:"guardrail,omitempty"`
	Telemetry    TelemetryOptions `json:"telemetry,omitempty"`
}

var (
	_ adapter.OutboundGroup          = (*Group)(nil)
	_ adapter.RoutedOutboundSelector = (*Group)(nil)
	_ adapter.Referrer               = (*Group)(nil)
)

type destLatencySample struct {
	ewmaMs float64
	at     time.Time
}

// armAccounting holds monotonic lifetime counters and unreported rollup buffers
// for an experiment arm identity (experimentID + arm name + concrete outbound).
// Continuing arms share the same *armAccounting pointer across hot-update commit
// and rollback so closed flows and pending samples are never lost or double-emitted.
type armAccounting struct {
	flowsOK       uint64
	flowsErr      uint64
	bytesRx       int64
	bytesTx       int64
	ttfbMs        []float64
	deliveryKbps  []float64
	lastSampleAt  time.Time
	autoRollbacks uint64
}

type armState struct {
	name     string
	tag      string
	weight   int
	outbound adapter.Outbound
	isCtrl   bool

	// Monotonic lifetime + rollup accounting (shared across continuing updates)
	acct *armAccounting

	// Generation-scoped guardrail state protected by Group.mu
	winOK        uint64
	winErr       uint64
	ewmaTTFB     float64
	hasTTFB      bool
	destTTFB     map[string]destLatencySample
	drainedUntil time.Time
	drainReason  string
}

type ArmSnapshot struct {
	Name          string     `json:"name"`
	Outbound      string     `json:"outbound"`
	Weight        int        `json:"weight"`
	IsControl     bool       `json:"is_control"`
	Drained       bool       `json:"drained"`
	DrainedUntil  *time.Time `json:"drained_until,omitempty"`
	DrainReason   string     `json:"drain_reason,omitempty"`
	FlowsOK       uint64     `json:"flows_ok"`
	FlowsErr      uint64     `json:"flows_err"`
	WinOK         uint64     `json:"win_ok"`
	WinErr        uint64     `json:"win_err"`
	EWMATTFBMs    float64    `json:"ewma_ttfb_ms"`
	AutoRollbacks uint64     `json:"auto_rollbacks"`
	LastSampleAt  *time.Time `json:"last_sample_at,omitempty"`
	PairedDests   int        `json:"paired_dests,omitempty"`
}

type GroupSnapshot struct {
	Tag                   string                `json:"tag"`
	ExperimentID          string                `json:"experiment_id"`
	ControlArm            string                `json:"control_arm"`
	BaselineArm           string                `json:"baseline_arm,omitempty"`
	BucketBy              string                `json:"bucket_by"`
	GuardEnabled          bool                  `json:"guard_enabled,omitempty"`
	GuardMinFlows         int                   `json:"guard_min_flows,omitempty"`
	GuardMaxErrorRate     float64               `json:"guard_max_error_rate,omitempty"`
	GuardCommonModeMargin float64               `json:"guard_common_mode_margin,omitempty"`
	Arms                  []ArmSnapshot         `json:"arms"`
	Telemetry             *telemetry.StoreStats `json:"telemetry,omitempty"`
	TelemetryStoreName    string                `json:"telemetry_store_name,omitempty"`
}

type Group struct {
	outbound.Adapter
	ctx                   context.Context
	outboundMgr           adapter.OutboundManager
	urlHistory            *urltest.HistoryStorage
	logger                log.ContextLogger
	options               Options
	experimentID          string
	bucketBy              string
	salt                  string
	guardEnabled          bool
	guardMinFlow          int
	guardMaxErr           float64
	guardCommonModeMargin float64
	guardTTFB             float64
	guardCooloff          time.Duration
	rollupInt             time.Duration
	sampleRate            float64
	telemetryDir          string
	telemetryPolicy       telemetry.Policy

	mu                 sync.RWMutex
	membershipRevision uint64
	dependencyTags     common.TypedValue[[]string]
	arms               []*armState
	control            *armState
	baseline           *armState
	interruptGroup     *interrupt.Group
	store              atomic.Pointer[telemetry.Store]
	runCtx             context.Context
	runCancel          context.CancelFunc
	bgWg               sync.WaitGroup
	nowFn              func() time.Time
	closed             bool
	drainTimer         *time.Timer
	drainTimerSeq      uint64
}

func New(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
	if len(options.Arms) < 2 {
		return nil, E.New("ab_test requires at least 2 arms")
	}
	if options.ExperimentID == "" {
		options.ExperimentID = tag
	}
	bucketBy := options.BucketBy
	if bucketBy == "" {
		bucketBy = "destination"
	}
	if bucketBy != "destination" && bucketBy != "connection" {
		return nil, E.New("unsupported ab_test bucket_by: ", bucketBy)
	}
	deps := make([]string, 0, len(options.Arms))
	seenNames := make(map[string]struct{}, len(options.Arms))
	seenOutbounds := make(map[string]struct{}, len(options.Arms))
	totalWeight := 0
	for _, a := range options.Arms {
		if a.Name == "" || a.Outbound == "" {
			return nil, E.New("ab_test arm requires non-empty name and outbound")
		}
		if a.Outbound == tag {
			return nil, E.New("ab_test arm cannot reference itself: ", tag)
		}
		if _, dup := seenNames[a.Name]; dup {
			return nil, E.New("duplicate ab_test arm name: ", a.Name)
		}
		seenNames[a.Name] = struct{}{}
		if _, dup := seenOutbounds[a.Outbound]; dup {
			return nil, E.New("duplicate ab_test arm outbound: ", a.Outbound)
		}
		seenOutbounds[a.Outbound] = struct{}{}
		if a.Weight < 0 {
			return nil, E.New("ab_test arm weight must be >= 0")
		}
		if a.Weight > maxTotalArmWeight-totalWeight {
			return nil, E.New("ab_test total arm weight exceeds maximum ", maxTotalArmWeight)
		}
		totalWeight += a.Weight
		deps = append(deps, a.Outbound)
	}
	if totalWeight <= 0 {
		return nil, E.New("ab_test total arm weight must be > 0")
	}
	guardEnabled := true
	if options.Guardrail.Enabled != nil {
		guardEnabled = *options.Guardrail.Enabled
	}
	minFlows := options.Guardrail.MinFlows
	if minFlows <= 0 {
		minFlows = defaultGuardMinFlows
	}
	maxErr := options.Guardrail.MaxErrorRate
	if maxErr <= 0 {
		maxErr = defaultGuardMaxErr
	}
	commonModeMargin := options.Guardrail.CommonModeMargin
	if math.IsNaN(commonModeMargin) || math.IsInf(commonModeMargin, 0) || commonModeMargin < 0 || commonModeMargin > 1 {
		return nil, E.New("ab_test guardrail common_mode_margin must be within [0, 1]")
	}
	ttfbRatio := options.Guardrail.MaxTTFBRatio
	if ttfbRatio <= 0 {
		ttfbRatio = defaultGuardTTFBMult
	}
	cooloff := time.Duration(options.Guardrail.RollbackCooloff)
	if cooloff <= 0 {
		cooloff = defaultRollbackCool
	}
	rollupInt := time.Duration(options.Telemetry.RollupInterval)
	if rollupInt <= 0 {
		rollupInt = defaultRollupInterval
	}
	sampleRate := options.Telemetry.SampleRate
	if sampleRate <= 0 {
		sampleRate = defaultSampleRate
	}
	var telemetryDir string
	var telemetryPolicy telemetry.Policy
	if options.Telemetry.OTLP != nil {
		if options.Telemetry.Dir == "" {
			return nil, E.New("ab_test telemetry otlp requires dir")
		}
		if err := telemetry.ValidateOTLP(*options.Telemetry.OTLP, options.Telemetry.MaxBytes); err != nil {
			return nil, E.Cause(err, "validate ab_test telemetry otlp")
		}
	}
	if options.Telemetry.Dir != "" {
		var err error
		telemetryDir, err = telemetry.ResolveDir(ctx, options.Telemetry.Dir)
		if err != nil {
			return nil, E.Cause(err, "resolve ab_test telemetry dir")
		}
		telemetryPolicy = telemetry.Policy{
			RetainSeconds:    uint64(time.Duration(options.Telemetry.Retain).Seconds()),
			RotateSeconds:    uint64(time.Duration(options.Telemetry.RotateInterval).Seconds()),
			SegmentBytes:     options.Telemetry.SegmentBytes,
			MaxBytes:         options.Telemetry.MaxBytes,
			ZstdLevel:        options.Telemetry.ZstdLevel,
			MaxBytesPerSec:   options.Telemetry.MaxBytesPerSec,
			MaxRecordsPerSec: options.Telemetry.MaxRecordsPerSec,
		}
		if err := telemetry.ValidatePolicy(telemetryPolicy); err != nil {
			return nil, E.Cause(err, "validate ab_test telemetry policy")
		}
	}
	g := &Group{
		Adapter:               outbound.NewAdapter(TypeABTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, deps),
		ctx:                   ctx,
		outboundMgr:           service.FromContext[adapter.OutboundManager](ctx),
		urlHistory:            service.PtrFromContext[urltest.HistoryStorage](ctx),
		logger:                logger,
		options:               options,
		experimentID:          options.ExperimentID,
		bucketBy:              bucketBy,
		salt:                  options.Salt,
		guardEnabled:          guardEnabled,
		guardMinFlow:          minFlows,
		guardMaxErr:           maxErr,
		guardCommonModeMargin: commonModeMargin,
		guardTTFB:             ttfbRatio,
		guardCooloff:          cooloff,
		rollupInt:             rollupInt,
		sampleRate:            sampleRate,
		telemetryDir:          telemetryDir,
		telemetryPolicy:       telemetryPolicy,
		interruptGroup:        interrupt.NewGroup(),
	}
	g.dependencyTags.Store(slices.Clone(deps))
	return g, nil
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
		g.arms = make([]*armState, 0, len(g.options.Arms))
		ctrlName := g.options.ControlArm
		if ctrlName == "" {
			ctrlName = g.options.Arms[0].Name
		}
		for _, ao := range g.options.Arms {
			out, loaded := g.outboundMgr.Outbound(ao.Outbound)
			if !loaded {
				return E.New("ab_test outbound not found: ", ao.Outbound)
			}
			as := &armState{
				name:     ao.Name,
				tag:      ao.Outbound,
				weight:   ao.Weight,
				outbound: out,
				isCtrl:   ao.Name == ctrlName,
				acct:     &armAccounting{},
			}
			g.arms = append(g.arms, as)
			if as.isCtrl {
				g.control = as
			}
		}
		if g.control == nil {
			return E.New("ab_test control_arm not found: ", ctrlName)
		}
		baseName := g.options.BaselineArm
		if baseName == "" {
			baseName = ctrlName
		}
		for _, a := range g.arms {
			if a.name == baseName {
				g.baseline = a
				break
			}
		}
		if g.baseline == nil {
			return E.New("ab_test baseline_arm not found: ", baseName)
		}
	case adapter.StartStateStarted:
		g.runCtx, g.runCancel = context.WithCancel(context.WithoutCancel(g.ctx))
		if g.telemetryDir != "" && g.store.Load() == nil {
			store, err := telemetry.OpenConfigured(g.telemetryDir, g.telemetryPolicy, g.options.Telemetry.OTLP)
			if err != nil {
				return E.Cause(err, "open ab_test telemetry")
			}
			g.store.Store(store)
		}
		if g.store.Load() != nil {
			g.bgWg.Add(1)
			go g.rollupLoop()
		}
		scope.Add(g.Close)
	}
	return nil
}

func (g *Group) Close() error {
	g.mu.Lock()
	g.closed = true
	g.drainTimerSeq++
	if g.drainTimer != nil {
		g.drainTimer.Stop()
		g.drainTimer = nil
	}
	g.mu.Unlock()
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
	case <-time.After(2 * time.Second):
	}
	if store := g.store.Load(); store != nil {
		g.emitRollup()
		_ = store.Close()
	}
	return nil
}

func (g *Group) All() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, 0, len(g.arms))
	for _, a := range g.arms {
		if !slices.Contains(out, a.tag) {
			out = append(out, a.tag)
		}
	}
	return out
}

func (g *Group) Dependencies() []string {
	return slices.Clone(g.dependencyTags.Load())
}

func (g *Group) Selected(_ string) adapter.Outbound {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.control != nil {
		return g.control.outbound
	}
	return nil
}

func (g *Group) AttachConnection(closer io.Closer) func() {
	return g.interruptGroup.Add(closer, true)
}

// References returns all non-drained arms with weight > 0 so ReferenceManager
// keeps warm mux sessions alive across all active experiment arms.
func (g *Group) References() ([]string, []string) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	now := g.now()
	refs := make([]string, 0, len(g.arms))
	for _, a := range g.arms {
		if !a.isCtrl && (a.weight <= 0 || (!a.drainedUntil.IsZero() && now.Before(a.drainedUntil))) {
			continue
		}
		if !slices.Contains(refs, a.tag) {
			refs = append(refs, a.tag)
		}
	}
	return refs, nil
}

func (g *Group) notifyReferences() {
	if g.urlHistory != nil {
		g.urlHistory.NotifyUpdated()
	}
}

func (g *Group) reconcileDrainTimerLocked() {
	g.drainTimerSeq++
	if g.drainTimer != nil {
		g.drainTimer.Stop()
		g.drainTimer = nil
	}
	if g.closed {
		return
	}
	now := g.now()
	var earliest time.Time
	for _, a := range g.arms {
		if a.isCtrl || a.weight <= 0 || a.drainedUntil.IsZero() || !now.Before(a.drainedUntil) {
			continue
		}
		if earliest.IsZero() || a.drainedUntil.Before(earliest) {
			earliest = a.drainedUntil
		}
	}
	if earliest.IsZero() {
		return
	}
	seq := g.drainTimerSeq
	delay := earliest.Sub(now)
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	g.drainTimer = time.AfterFunc(delay, func() {
		g.onDrainExpiry(seq)
	})
}

func (g *Group) onDrainExpiry(seq uint64) {
	g.mu.Lock()
	if g.closed || g.drainTimerSeq != seq {
		g.mu.Unlock()
		return
	}
	g.reconcileDrainTimerLocked()
	g.mu.Unlock()
	g.notifyReferences()
}

func (g *Group) SelectForRoute(network string, metadata adapter.InboundContext) (adapter.Outbound, func(), error) {
	return g.selectForRouteVisited(network, metadata, nil)
}

func (g *Group) selectForRouteVisited(network string, metadata adapter.InboundContext, outerVisited map[string]struct{}) (adapter.Outbound, func(), error) {
	netName := N.NetworkName(network)
	destHost := destKey(metadata)
	if selfTag := g.Tag(); selfTag != "" && outerVisited != nil {
		if _, seen := outerVisited[selfTag]; seen {
			return nil, nil, E.New("ab_test nested group resolution detected cycle involving ", selfTag)
		}
	}

	for attempt := 0; attempt < maxNestedSelectRetry; attempt++ {
		visited := make(map[string]struct{}, len(outerVisited)+4)
		for tag := range outerVisited {
			visited[tag] = struct{}{}
		}
		if selfTag := g.Tag(); selfTag != "" {
			visited[selfTag] = struct{}{}
		}

		g.mu.RLock()
		gen := g.membershipRevision
		expID := g.experimentID
		arm := g.pickArmLocked(netName, destHost)
		if arm == nil {
			g.mu.RUnlock()
			return nil, nil, E.New("ab_test: no eligible arm for ", netName)
		}
		concrete := arm.outbound
		var releases []func()
		var dialer N.Dialer = concrete
		// When the arm points directly to a leaf (not a nested group), acquire any
		// dialer lease while still holding g.mu.RLock so concurrent retirement
		// cannot race between arm selection and lease acquisition.
		_, isRSel := concrete.(adapter.RoutedOutboundSelector)
		_, isGrp := concrete.(adapter.OutboundGroup)
		if !isRSel && !isGrp {
			if leaser, ok := concrete.(adapter.OutboundWithDialerLease); ok {
				d, rel, err := leaser.AcquireDialer()
				if err != nil {
					g.mu.RUnlock()
					return nil, nil, err
				}
				dialer = d
				if rel != nil {
					releases = append(releases, rel)
				}
			}
			g.mu.RUnlock()
			var relOnce sync.Once
			release := func() {
				relOnce.Do(func() {
					for _, r := range releases {
						r()
					}
				})
			}
			return &armOutbound{
				group:        g,
				arm:          arm,
				generation:   gen,
				experimentID: expID,
				concrete:     concrete,
				dialer:       dialer,
				destHost:     destHost,
			}, release, nil
		}
		g.mu.RUnlock()

		releaseAll := func() {
			for _, r := range releases {
				r()
			}
		}

		// If the chosen arm is itself an OutboundGroup / RoutedOutboundSelector,
		// recursively resolve it using lease-aware APIs with cycle detection via
		// the shared visited path, and verify that g did not commit a new
		// membership generation mid-resolution on both success and failure.
		leasedByParent := false
		var resolveErr error
		for {
			if rsel, ok := concrete.(adapter.RoutedOutboundSelector); ok {
				tag := concrete.Tag()
				if tag != "" {
					if _, seen := visited[tag]; seen {
						resolveErr = E.New("ab_test nested group resolution detected cycle involving ", tag)
						break
					}
				}
				var (
					next adapter.Outbound
					rel  func()
					err  error
				)
				if nestedAB, isAB := rsel.(*Group); isAB {
					next, rel, err = nestedAB.selectForRouteVisited(netName, metadata, visited)
				} else {
					if tag != "" {
						visited[tag] = struct{}{}
					}
					next, rel, err = rsel.SelectForRoute(netName, metadata)
				}
				if err != nil {
					resolveErr = err
					break
				}
				if next == nil {
					if rel != nil {
						rel()
					}
					resolveErr = E.New("ab_test nested group has no selection: ", tag)
					break
				}
				if rel != nil {
					releases = append(releases, rel)
				}
				concrete = next
				leasedByParent = true
				continue
			}
			if grpLease, ok := concrete.(adapter.OutboundGroupWithDialerLease); ok {
				tag := grpLease.Tag()
				if tag != "" {
					if _, seen := visited[tag]; seen {
						resolveErr = E.New("ab_test nested group resolution detected cycle involving ", tag)
						break
					}
					visited[tag] = struct{}{}
				}
				next, rel, err := grpLease.SelectedWithDialerLease(netName)
				if err != nil {
					resolveErr = err
					break
				}
				if next == nil {
					if rel != nil {
						rel()
					}
					resolveErr = E.New("ab_test nested group has no selection: ", tag)
					break
				}
				if rel != nil {
					releases = append(releases, rel)
				}
				concrete = next
				leasedByParent = true
				continue
			}
			if grp, ok := concrete.(adapter.OutboundGroup); ok {
				tag := grp.Tag()
				if tag != "" {
					if _, seen := visited[tag]; seen {
						resolveErr = E.New("ab_test nested group resolution detected cycle involving ", tag)
						break
					}
					visited[tag] = struct{}{}
				}
				next := grp.Selected(netName)
				if next == nil {
					resolveErr = E.New("ab_test nested group has no selection: ", tag)
					break
				}
				concrete = next
				leasedByParent = false
				continue
			}
			break
		}
		if resolveErr == nil {
			dialer = concrete
			if !leasedByParent {
				if leaser, ok := concrete.(adapter.OutboundWithDialerLease); ok {
					d, rel, err := leaser.AcquireDialer()
					if err != nil {
						resolveErr = err
					} else {
						dialer = d
						if rel != nil {
							releases = append(releases, rel)
						}
					}
				}
			}
		}

		if errors.Is(resolveErr, tiersticky.ErrExitPinnedUnavailable) {
			releaseAll()
			return nil, nil, resolveErr
		}
		g.mu.RLock()
		consistent := g.membershipRevision == gen
		g.mu.RUnlock()
		if !consistent {
			releaseAll()
			continue
		}
		if resolveErr != nil {
			releaseAll()
			return nil, nil, resolveErr
		}

		var relOnce sync.Once
		release := func() {
			relOnce.Do(func() {
				for _, r := range releases {
					r()
				}
			})
		}
		return &armOutbound{
			group:        g,
			arm:          arm,
			generation:   gen,
			experimentID: expID,
			concrete:     concrete,
			dialer:       dialer,
			destHost:     destHost,
		}, release, nil
	}
	return nil, nil, E.New("ab_test membership changed concurrently during nested selection")
}

func (g *Group) pickArmLocked(network, destHost string) *armState {
	now := g.now()
	active := make([]*armState, 0, len(g.arms))
	totalWeight := 0
	for _, a := range g.arms {
		if !common.Contains(a.outbound.Network(), network) {
			continue
		}
		if a.weight <= 0 {
			continue
		}
		if !a.isCtrl && !a.drainedUntil.IsZero() && now.Before(a.drainedUntil) {
			continue
		}
		active = append(active, a)
		totalWeight += a.weight
	}
	if len(active) == 0 || totalWeight <= 0 {
		if g.control != nil && common.Contains(g.control.outbound.Network(), network) {
			return g.control
		}
		return nil
	}
	var bucket int
	if g.bucketBy == "destination" && destHost != "" {
		h := fnv.New32a()
		_, _ = h.Write([]byte(g.experimentID))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(g.salt))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(destHost))
		bucket = int(h.Sum32() % uint32(totalWeight))
	} else {
		bucket = rand.IntN(totalWeight)
	}
	acc := 0
	for _, a := range active {
		acc += a.weight
		if bucket < acc {
			return a
		}
	}
	return active[len(active)-1]
}

func (g *Group) recordOutcome(arm *armState, generation uint64, origExpID, network, destHost string, dialDur, ttfb, dur time.Duration, rx, tx int64, snap tcpinfo.Snapshot, err error) {
	now := g.now()
	isErr := err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) && !errors.Is(err, net.ErrClosed)

	var deliveryKbps float64
	if snap.Valid && snap.DeliveryRateBps > 0 {
		deliveryKbps = float64(snap.DeliveryRateBps) / 1000.0
	} else if rx >= 64*1024 && dur > 50*time.Millisecond {
		deliveryKbps = (float64(rx) * 8.0 / dur.Seconds()) / 1000.0
	}

	var rollbackRec *telemetry.Record
	g.mu.Lock()
	expID := origExpID
	if expID == "" {
		expID = g.experimentID
	}
	// Always credit monotonic lifetime counters and pending rollup buffers on
	// arm.acct (shared across continuing updates and retained through rollback
	// even if the arm is temporarily absent or another experiment is active).
	if arm.acct != nil {
		if isErr {
			arm.acct.flowsErr++
		} else {
			arm.acct.flowsOK++
		}
		arm.acct.bytesRx += rx
		arm.acct.bytesTx += tx
		arm.acct.lastSampleAt = now
		if ttfb >= 5*time.Millisecond && ttfb <= 10*time.Second && len(arm.acct.ttfbMs) < maxRollupSamples {
			arm.acct.ttfbMs = append(arm.acct.ttfbMs, float64(ttfb.Milliseconds()))
		}
		if deliveryKbps > 0 && len(arm.acct.deliveryKbps) < maxRollupSamples {
			arm.acct.deliveryKbps = append(arm.acct.deliveryKbps, math.Round(deliveryKbps*10)/10)
		}
	}
	if generation != g.membershipRevision {
		// Never contaminate post-update or saved rollback guardrail windows/drains
		// with outcomes from an older generation.
		g.mu.Unlock()
	} else {
		if isErr {
			arm.winErr++
		} else {
			arm.winOK++
		}
		if ttfb >= 5*time.Millisecond && ttfb <= 10*time.Second {
			ms := float64(ttfb.Milliseconds())
			if !arm.hasTTFB {
				arm.ewmaTTFB = ms
				arm.hasTTFB = true
			} else {
				arm.ewmaTTFB = 0.25*ms + 0.75*arm.ewmaTTFB
			}
			if destHost != "" {
				recordDestTTFB(arm, destHost, ms, now)
			}
		}

		// Automatic guardrail rollback for non-control treatment arms.
		// Error-rate guardrail runs even at 0/100; latency comparison requires
		// an active weighted control arm with fresh destination-paired samples
		// so heterogeneous destination mixes cannot cause false rollbacks.
		if g.guardEnabled && !arm.isCtrl && (arm.drainedUntil.IsZero() || !now.Before(arm.drainedUntil)) {
			total := arm.winOK + arm.winErr
			if int(total) >= g.guardMinFlow {
				errRate := float64(arm.winErr) / float64(total)
				reason := ""
				refArm := g.baseline
				if refArm == nil {
					refArm = g.control
				}
				var pairedDests int
				var medianRatio float64
				if refArm != nil && refArm != arm {
					pairedDests, medianRatio = pairedTTFBRatio(arm, refArm, now)
				}
				if errRate >= g.guardMaxErr {
					reason = "error_rate_exceeded"
				} else if refArm != nil && refArm != arm && refArm.weight > 0 && pairedDests >= minPairedDests && medianRatio > g.guardTTFB {
					reason = "ttfb_regression_vs_control"
				}
				if reason != "" {
					arm.drainedUntil = now.Add(g.guardCooloff)
					arm.drainReason = reason
					if arm.acct != nil {
						arm.acct.autoRollbacks++
					}
					arm.winOK = 0
					arm.winErr = 0
					g.reconcileDrainTimerLocked()
					ctrlTTFB := 0.0
					if g.control != nil {
						ctrlTTFB = math.Round(g.control.ewmaTTFB*10) / 10
					}
					rec := telemetry.Record{
						TsMs:    uint64(now.UnixMilli()),
						Level:   "warning",
						Service: "sing-box.ab_test",
						Code:    "ab_auto_rollback",
						Msg:     reason,
						Fields: map[string]any{
							"experiment_id": g.experimentID,
							"arm":           arm.name,
							"outbound":      arm.tag,
							"reason":        reason,
							"err_rate":      math.Round(errRate*1000) / 1000,
							"arm_ewma_ms":   math.Round(arm.ewmaTTFB*10) / 10,
							"ctrl_ewma_ms":  ctrlTTFB,
							"paired_dests":  pairedDests,
							"median_ratio":  math.Round(medianRatio*100) / 100,
							"cooloff_sec":   int64(g.guardCooloff.Seconds()),
						},
					}
					rollbackRec = &rec
				}
			}
		}
		expID = g.experimentID
		g.mu.Unlock()
	}

	if rollbackRec != nil {
		g.notifyReferences()
	}
	if store := g.store.Load(); store != nil {
		if rollbackRec != nil {
			store.Emit(*rollbackRec)
		}
		if isErr || rand.Float64() < g.sampleRate {
			lvl := "info"
			errStr := ""
			if isErr {
				lvl = "warning"
				errStr = err.Error()
			}
			store.Emit(telemetry.Record{
				TsMs:    uint64(now.UnixMilli()),
				Level:   lvl,
				Service: "sing-box.ab_test",
				Code:    "ab_flow_sample",
				Msg:     "ab flow completed",
				Fields: map[string]any{
					"experiment_id": expID,
					"arm":           arm.name,
					"outbound":      arm.tag,
					"network":       network,
					"dest_host":     destHost,
					"dial_ms":       dialDur.Milliseconds(),
					"ttfb_ms":       ttfb.Milliseconds(),
					"duration_ms":   dur.Milliseconds(),
					"bytes_rx":      rx,
					"bytes_tx":      tx,
					"delivery_kbps": math.Round(deliveryKbps*10) / 10,
					"err":           errStr,
				},
			})
		}
	}
}

func (g *Group) rollupLoop() {
	defer g.bgWg.Done()
	t := time.NewTicker(g.rollupInt)
	defer t.Stop()
	for {
		select {
		case <-g.runCtx.Done():
			return
		case <-t.C:
			g.emitRollup()
		}
	}
}

func (g *Group) emitRollup() {
	store := g.store.Load()
	if store == nil {
		return
	}
	now := g.now()
	nowMs := uint64(now.UnixMilli())
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, a := range g.arms {
		drained := !a.drainedUntil.IsZero() && now.Before(a.drainedUntil)
		store.Emit(telemetry.Record{
			TsMs:    nowMs,
			Level:   "info",
			Service: "sing-box.ab_test",
			Code:    "ab_metric_rollup",
			Msg:     "ab arm rollup",
			Fields: map[string]any{
				"experiment_id":     g.experimentID,
				"arm":               a.name,
				"outbound":          a.tag,
				"weight":            a.weight,
				"is_control":        a.isCtrl,
				"drained":           drained,
				"drain_reason":      a.drainReason,
				"flows_ok":          a.acct.flowsOK,
				"flows_err":         a.acct.flowsErr,
				"bytes_rx":          a.acct.bytesRx,
				"bytes_tx":          a.acct.bytesTx,
				"ttfb_p50_ms":       pct(a.acct.ttfbMs, 0.50),
				"ttfb_p90_ms":       pct(a.acct.ttfbMs, 0.90),
				"ewma_ttfb_ms":      math.Round(a.ewmaTTFB*10) / 10,
				"delivery_kbps_p50": pct(a.acct.deliveryKbps, 0.50),
				"auto_rollbacks":    a.acct.autoRollbacks,
			},
		})
		a.acct.ttfbMs = a.acct.ttfbMs[:0]
		a.acct.deliveryKbps = a.acct.deliveryKbps[:0]
	}
}

func recordDestTTFB(arm *armState, destHost string, ms float64, now time.Time) {
	if arm.destTTFB == nil {
		arm.destTTFB = make(map[string]destLatencySample)
	}
	if cur, ok := arm.destTTFB[destHost]; ok && now.Sub(cur.at) <= destSampleTTL {
		arm.destTTFB[destHost] = destLatencySample{ewmaMs: 0.25*ms + 0.75*cur.ewmaMs, at: now}
		return
	}
	if len(arm.destTTFB) >= maxDestTTFBEntries {
		cutoff := now.Add(-destSampleTTL)
		for host, sample := range arm.destTTFB {
			if sample.at.Before(cutoff) {
				delete(arm.destTTFB, host)
			}
		}
		if len(arm.destTTFB) >= maxDestTTFBEntries {
			var oldestHost string
			var oldestAt time.Time
			for host, sample := range arm.destTTFB {
				if oldestHost == "" || sample.at.Before(oldestAt) {
					oldestHost = host
					oldestAt = sample.at
				}
			}
			if oldestHost != "" {
				delete(arm.destTTFB, oldestHost)
			}
		}
	}
	arm.destTTFB[destHost] = destLatencySample{ewmaMs: ms, at: now}
}

func pairedTTFBRatio(arm, ctrl *armState, now time.Time) (int, float64) {
	if arm == nil || ctrl == nil || len(arm.destTTFB) == 0 || len(ctrl.destTTFB) == 0 {
		return 0, 0
	}
	cutoff := now.Add(-destSampleTTL)
	ratios := make([]float64, 0, min(len(arm.destTTFB), len(ctrl.destTTFB)))
	for host, aSample := range arm.destTTFB {
		if aSample.at.Before(cutoff) {
			continue
		}
		cSample, ok := ctrl.destTTFB[host]
		if !ok || cSample.at.Before(cutoff) || cSample.ewmaMs <= 20 {
			continue
		}
		ratios = append(ratios, aSample.ewmaMs/cSample.ewmaMs)
	}
	if len(ratios) == 0 {
		return 0, 0
	}
	slices.Sort(ratios)
	return len(ratios), ratios[len(ratios)/2]
}

func (g *Group) Snapshot() GroupSnapshot {
	g.mu.RLock()
	defer g.mu.RUnlock()
	now := g.now()
	controlName := ""
	if g.control != nil {
		controlName = g.control.name
	}
	baselineName := controlName
	if g.baseline != nil {
		baselineName = g.baseline.name
	}
	var telStats *telemetry.StoreStats
	var telStoreName string
	if store := g.store.Load(); store != nil {
		s := store.Stats()
		telStats = &s
		telStoreName = filepath.Base(g.telemetryDir)
	}
	snap := GroupSnapshot{
		Tag:                   g.Tag(),
		ExperimentID:          g.experimentID,
		ControlArm:            controlName,
		BaselineArm:           baselineName,
		BucketBy:              g.bucketBy,
		GuardEnabled:          g.guardEnabled,
		GuardMinFlows:         g.guardMinFlow,
		GuardMaxErrorRate:     g.guardMaxErr,
		GuardCommonModeMargin: g.guardCommonModeMargin,
		Arms:                  make([]ArmSnapshot, 0, len(g.arms)),
		Telemetry:             telStats,
		TelemetryStoreName:    telStoreName,
	}
	for _, a := range g.arms {
		drained := !a.drainedUntil.IsZero() && now.Before(a.drainedUntil)
		var until *time.Time
		if drained {
			t := a.drainedUntil
			until = &t
		}
		var lastSample *time.Time
		if !a.acct.lastSampleAt.IsZero() {
			t := a.acct.lastSampleAt
			lastSample = &t
		}
		paired := 0
		refArm := g.baseline
		if refArm == nil {
			refArm = g.control
		}
		if !a.isCtrl && refArm != nil && refArm != a {
			paired, _ = pairedTTFBRatio(a, refArm, now)
		}
		snap.Arms = append(snap.Arms, ArmSnapshot{
			Name:          a.name,
			Outbound:      a.tag,
			Weight:        a.weight,
			IsControl:     a.isCtrl,
			Drained:       drained,
			DrainedUntil:  until,
			DrainReason:   a.drainReason,
			FlowsOK:       a.acct.flowsOK,
			FlowsErr:      a.acct.flowsErr,
			WinOK:         a.winOK,
			WinErr:        a.winErr,
			EWMATTFBMs:    math.Round(a.ewmaTTFB*10) / 10,
			AutoRollbacks: a.acct.autoRollbacks,
			LastSampleAt:  lastSample,
			PairedDests:   paired,
		})
	}
	return snap
}

func (g *Group) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	m, rel, err := g.SelectForRoute(network, adapter.InboundContext{Destination: destination})
	if err != nil {
		return nil, err
	}
	c, err := m.DialContext(ctx, network, destination)
	if err != nil {
		rel()
		return nil, err
	}
	return &relConn{ExtendedConn: bufio.NewExtendedConn(c), release: rel}, nil
}

func (g *Group) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	m, rel, err := g.SelectForRoute(N.NetworkUDP, adapter.InboundContext{Destination: destination})
	if err != nil {
		return nil, err
	}
	pc, err := m.ListenPacket(ctx, destination)
	if err != nil {
		rel()
		return nil, err
	}
	return &relPacketConn{PacketConn: pc, release: rel}, nil
}

type armOutbound struct {
	group        *Group
	arm          *armState
	generation   uint64
	experimentID string
	concrete     adapter.Outbound
	dialer       N.Dialer
	destHost     string
}

func (a *armOutbound) Type() string           { return a.concrete.Type() }
func (a *armOutbound) Tag() string            { return a.concrete.Tag() }
func (a *armOutbound) Network() []string      { return a.concrete.Network() }
func (a *armOutbound) Dependencies() []string { return a.concrete.Dependencies() }

func (a *armOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	t0 := time.Now()
	c, err := a.dialer.DialContext(ctx, network, destination)
	dur := time.Since(t0)
	if err != nil {
		a.group.recordOutcome(a.arm, a.generation, a.experimentID, network, a.destHost, dur, 0, dur, 0, 0, tcpinfo.Snapshot{}, err)
		return nil, err
	}
	return &armConn{
		ExtendedConn: bufio.NewExtendedConn(c),
		raw:          c,
		group:        a.group,
		arm:          a.arm,
		generation:   a.generation,
		experimentID: a.experimentID,
		network:      network,
		destHost:     a.destHost,
		startedAt:    time.Now(),
		dialDur:      dur,
	}, nil
}

func (a *armOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	t0 := time.Now()
	pc, err := a.dialer.ListenPacket(ctx, destination)
	dur := time.Since(t0)
	if err != nil {
		a.group.recordOutcome(a.arm, a.generation, a.experimentID, N.NetworkUDP, a.destHost, dur, 0, dur, 0, 0, tcpinfo.Snapshot{}, err)
		return nil, err
	}
	return pc, nil
}

type armConn struct {
	N.ExtendedConn
	raw          net.Conn
	group        *Group
	arm          *armState
	generation   uint64
	experimentID string
	network      string
	destHost     string
	startedAt    time.Time
	dialDur      time.Duration
	rx           atomic.Int64
	tx           atomic.Int64
	firstWriteNs atomic.Int64
	ttfbNs       atomic.Int64
	ttfbOnce     atomic.Bool
	firstErr     atomic.Pointer[error]
	closeOnce    sync.Once
}

func (c *armConn) FrontHeadroom() int          { return N.CalculateFrontHeadroom(c.ExtendedConn) }
func (c *armConn) RearHeadroom() int           { return N.CalculateRearHeadroom(c.ExtendedConn) }
func (c *armConn) NeedHandshakeForWrite() bool { return N.NeedHandshakeForWrite(c.ExtendedConn) }
func (c *armConn) NeedHandshakeForRead() bool  { return N.NeedHandshakeForRead(c.ExtendedConn) }
func (c *armConn) CloseWrite() error           { return N.CloseWrite(c.raw) }
func (c *armConn) Upstream() any               { return c.raw }

func (c *armConn) Read(p []byte) (int, error) {
	n, err := c.ExtendedConn.Read(p)
	if n > 0 {
		if c.ttfbOnce.CompareAndSwap(false, true) {
			if w := c.firstWriteNs.Load(); w > 0 {
				c.ttfbNs.Store(int64(time.Since(time.Unix(0, w))))
			}
		}
		c.rx.Add(int64(n))
	}
	if err != nil && !errors.Is(err, io.EOF) {
		c.firstErr.CompareAndSwap(nil, &err)
	}
	return n, err
}

func (c *armConn) ReadBuffer(b *buf.Buffer) error {
	before := b.Len()
	err := c.ExtendedConn.ReadBuffer(b)
	if delta := b.Len() - before; delta > 0 {
		if c.ttfbOnce.CompareAndSwap(false, true) {
			if w := c.firstWriteNs.Load(); w > 0 {
				c.ttfbNs.Store(int64(time.Since(time.Unix(0, w))))
			}
		}
		c.rx.Add(int64(delta))
	}
	if err != nil && !errors.Is(err, io.EOF) {
		c.firstErr.CompareAndSwap(nil, &err)
	}
	return err
}

func (c *armConn) Write(p []byte) (int, error) {
	c.firstWriteNs.CompareAndSwap(0, time.Now().UnixNano())
	n, err := c.ExtendedConn.Write(p)
	if n > 0 {
		c.tx.Add(int64(n))
	}
	if err != nil && !errors.Is(err, io.EOF) {
		c.firstErr.CompareAndSwap(nil, &err)
	}
	return n, err
}

func (c *armConn) WriteBuffer(b *buf.Buffer) error {
	c.firstWriteNs.CompareAndSwap(0, time.Now().UnixNano())
	before := b.Len()
	err := c.ExtendedConn.WriteBuffer(b)
	if err == nil && before > 0 {
		c.tx.Add(int64(before))
	}
	if err != nil && !errors.Is(err, io.EOF) {
		c.firstErr.CompareAndSwap(nil, &err)
	}
	return err
}

func (c *armConn) Close() error {
	c.closeOnce.Do(func() {
		var err error
		if v := c.firstErr.Load(); v != nil {
			err = *v
		}
		snap := tcpinfo.Read(c.raw)
		c.group.recordOutcome(c.arm, c.generation, c.experimentID, c.network, c.destHost, c.dialDur, time.Duration(c.ttfbNs.Load()), time.Since(c.startedAt), c.rx.Load(), c.tx.Load(), snap, err)
	})
	return c.ExtendedConn.Close()
}

type relConn struct {
	N.ExtendedConn
	release   func()
	closeOnce sync.Once
}

func (c *relConn) Close() error {
	c.closeOnce.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return c.ExtendedConn.Close()
}

type relPacketConn struct {
	net.PacketConn
	release   func()
	closeOnce sync.Once
}

func (c *relPacketConn) Close() error {
	c.closeOnce.Do(func() {
		if c.release != nil {
			c.release()
		}
	})
	return c.PacketConn.Close()
}

func destKey(md adapter.InboundContext) string {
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

func pct(vals []float64, p float64) float64 {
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
