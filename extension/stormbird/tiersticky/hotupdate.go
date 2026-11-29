package tiersticky

import (
	"errors"
	"maps"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

var _ group.MembershipParticipant = (*UpdateTransaction)(nil)

// ErrHotUpdateIneligible indicates an option change cannot be applied in place
// (e.g. telemetry directory/policy change) and must fall back to a structural
// engine reload.
var ErrHotUpdateIneligible = errors.New("tier_sticky hot update ineligible")

type runtimeParams struct {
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
	ewmaAlpha              float64
	tierPenalty            float64
	switchThreshold        float64
	qualityWindow          int
	failureLimit           int
	failureWindow          time.Duration
	baseEjection           time.Duration
	maxEjection            time.Duration
	cooldown               time.Duration
	passiveConfirmHosts    int
	commonModeThreshold    int
	throughputFloorKbps    float64
	standbyCount           int
	raceEnabled            bool
	raceMinDelay           time.Duration
	raceMaxDelay           time.Duration
	raceBudget             float64
}

func (g *Group) captureParamsLocked() runtimeParams {
	return runtimeParams{
		options:                g.options,
		strictTiers:            g.strictTiers,
		allowExitDeg:           g.allowExitDeg,
		requiredExit:           g.requiredExit,
		dispatchMode:           g.dispatchMode,
		stickyTTL:              g.stickyTTL,
		stickySpillConcurrency: g.stickySpillConcurrency,
		probeURL:               g.probeURL,
		probeInterval:          g.probeInterval,
		fullRankInt:            g.fullRankInt,
		probeTimeout:           g.probeTimeout,
		idleTimeout:            g.idleTimeout,
		lazyTiers:              g.lazyTiers,
		probeOwner:             g.probeOwner,
		ewmaAlpha:              g.ewmaAlpha,
		tierPenalty:            g.tierPenalty,
		switchThreshold:        g.switchThreshold,
		qualityWindow:          g.qualityWindow,
		failureLimit:           g.failureLimit,
		failureWindow:          g.failureWindow,
		baseEjection:           g.baseEjection,
		maxEjection:            g.maxEjection,
		cooldown:               g.cooldown,
		passiveConfirmHosts:    g.passiveConfirmHosts,
		commonModeThreshold:    g.commonModeThreshold,
		throughputFloorKbps:    g.throughputFloorKbps,
		standbyCount:           g.standbyCount,
		raceEnabled:            g.raceEnabled,
		raceMinDelay:           g.raceMinDelay,
		raceMaxDelay:           g.raceMaxDelay,
		raceBudget:             g.raceBudget,
	}
}

func (g *Group) applyParamsLocked(p runtimeParams) {
	g.options = p.options
	g.strictTiers = p.strictTiers
	g.allowExitDeg = p.allowExitDeg
	g.requiredExit = p.requiredExit
	g.dispatchMode = p.dispatchMode
	g.stickyTTL = p.stickyTTL
	g.stickySpillConcurrency = p.stickySpillConcurrency
	g.probeURL = p.probeURL
	g.probeInterval = p.probeInterval
	g.fullRankInt = p.fullRankInt
	g.probeTimeout = p.probeTimeout
	g.idleTimeout = p.idleTimeout
	g.lazyTiers = p.lazyTiers
	g.probeOwner = p.probeOwner
	g.ewmaAlpha = p.ewmaAlpha
	g.tierPenalty = p.tierPenalty
	g.switchThreshold = p.switchThreshold
	g.qualityWindow = p.qualityWindow
	g.failureLimit = p.failureLimit
	g.failureWindow = p.failureWindow
	g.baseEjection = p.baseEjection
	g.maxEjection = p.maxEjection
	g.cooldown = p.cooldown
	g.passiveConfirmHosts = p.passiveConfirmHosts
	g.commonModeThreshold = p.commonModeThreshold
	g.throughputFloorKbps = p.throughputFloorKbps
	g.standbyCount = p.standbyCount
	g.raceEnabled = p.raceEnabled
	g.raceMinDelay = p.raceMinDelay
	g.raceMaxDelay = p.raceMaxDelay
	g.raceBudget = p.raceBudget
}

// UpdateTransaction represents a validated two-phase in-place update for an
// active tier_sticky group (member additions/removals and/or tuning params).
// Existing in-flight connections are never interrupted.
type UpdateTransaction struct {
	group            *Group
	mu               sync.Mutex
	enrolled         bool
	committed        bool
	rolled           bool
	expectedRevision uint64
	resolve          func(tag string) (adapter.Outbound, bool)

	nextParams   runtimeParams
	nextDeps     []string
	nextMembers  []adapter.Outbound
	nextResolved map[string]adapter.Outbound

	prevParams      runtimeParams
	prevDeps        []string
	prevTags        []string
	prevLeaves      map[string]*leafState
	prevOrdered     []*leafState
	prevSelectedTCP *leafState
	prevSelectedUDP *leafState
	prevPinnedTCP   string
	prevPinnedUDP   string
	prevSticky      map[string]stickyEntry
}

// PrepareUpdate validates options and resolves all member outbounds without
// mutating the running group.
func (g *Group) PrepareUpdate(options Options, resolve func(tag string) (adapter.Outbound, bool)) (*UpdateTransaction, error) {
	if resolve == nil {
		return nil, E.New("tier_sticky hot update requires outbound resolver")
	}
	g.mu.RLock()
	curTelemetry := g.options.Telemetry
	curAllowExitDeg := g.allowExitDeg
	curRequiredExit := g.requiredExit
	expectedRev := g.membershipRevision
	g.mu.RUnlock()
	if options.Telemetry != curTelemetry {
		return nil, ErrHotUpdateIneligible
	}
	if options.RequiredExit != "" && options.AllowExitDegradation != nil && *options.AllowExitDegradation {
		return nil, E.New("tier_sticky required_exit cannot be combined with allow_exit_degradation=true")
	}
	allowExitDeg := options.RequiredExit == ""
	if options.AllowExitDegradation != nil {
		allowExitDeg = *options.AllowExitDegradation
	}
	if allowExitDeg != curAllowExitDeg || options.RequiredExit != curRequiredExit {
		return nil, ErrHotUpdateIneligible
	}
	if len(options.Outbounds) == 0 {
		return nil, E.New("tier_sticky requires at least one outbound")
	}
	resolved := make(map[string]adapter.Outbound, len(options.Outbounds))
	for i, member := range options.Outbounds {
		if member == "" {
			return nil, E.New("tier_sticky outbound tag must not be empty")
		}
		if member == g.Tag() {
			return nil, E.New("tier_sticky outbound cannot reference itself: ", g.Tag())
		}
		if slices.Contains(options.Outbounds[:i], member) {
			return nil, E.New("duplicate outbound tag: ", member)
		}
		out, ok := resolve(member)
		if !ok || out == nil {
			return nil, E.New("outbound ", i, " not found: ", member)
		}
		if _, nested := out.(adapter.OutboundGroup); nested {
			return nil, E.New("tier_sticky does not support nested outbound group: ", member)
		}
		if _, nested := out.(adapter.RoutedOutboundSelector); nested {
			return nil, E.New("tier_sticky does not support nested outbound selector: ", member)
		}
		resolved[member] = out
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
	if options.RequiredExit != "" {
		matched := false
		for _, member := range options.Outbounds {
			if options.FailureDomains[member].Exit == options.RequiredExit {
				matched = true
				break
			}
		}
		if !matched {
			return nil, E.New("tier_sticky required_exit has no matching outbound: ", options.RequiredExit)
		}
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

	optsCopy := options
	optsCopy.Outbounds = slices.Clone(options.Outbounds)
	if options.Tiers != nil {
		optsCopy.Tiers = maps.Clone(options.Tiers)
	}
	if options.FailureDomains != nil {
		optsCopy.FailureDomains = maps.Clone(options.FailureDomains)
	}

	raceMin := orDefaultDuration(time.Duration(options.StaggerRace.MinDelay), defaultRaceMinDelay)
	raceMax := orDefaultDuration(time.Duration(options.StaggerRace.MaxDelay), defaultRaceMaxDelay)
	if raceMax < raceMin {
		raceMax = raceMin
	}
	standby := max(0, options.Failover.StandbyCount)
	if options.Failover.StandbyCount == 0 {
		standby = 1
	}

	params := runtimeParams{
		options:                optsCopy,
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
		probeOwner:             orDefaultString(options.Probe.Owner, "tier_sticky:"+g.Tag()),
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
		standbyCount:           standby,
		raceEnabled:            options.StaggerRace.Enabled,
		raceMinDelay:           raceMin,
		raceMaxDelay:           raceMax,
		raceBudget:             clampFloat(orDefaultFloat(options.StaggerRace.BudgetRatio, defaultRaceBudgetRatio), 0.01, 0.5),
	}
	nextMembers := make([]adapter.Outbound, 0, len(optsCopy.Outbounds))
	for _, tag := range optsCopy.Outbounds {
		nextMembers = append(nextMembers, resolved[tag])
	}
	return &UpdateTransaction{
		group:            g,
		expectedRevision: expectedRev,
		resolve:          resolve,
		nextParams:       params,
		nextDeps:         slices.Clone(optsCopy.Outbounds),
		nextMembers:      nextMembers,
		nextResolved:     resolved,
	}, nil
}

// Tag, TryLock, Unlock, ProposedDependencies, ResolveOutbound,
// PreflightCommitLocked, ApplyCommitLocked, PreflightRollbackLocked, and
// ApplyRollbackLocked implement protocol/group.MembershipParticipant so
// tier_sticky updates publish atomically alongside native and ab_test groups
// under one lock barrier.
func (tx *UpdateTransaction) Tag() string             { return tx.group.Tag() }
func (tx *UpdateTransaction) Group() adapter.Outbound { return tx.group }
func (tx *UpdateTransaction) Lock()                   { tx.group.mu.Lock() }
func (tx *UpdateTransaction) TryLock() bool           { return tx.group.mu.TryLock() }
func (tx *UpdateTransaction) Unlock()                 { tx.group.mu.Unlock() }

func (tx *UpdateTransaction) Enroll() bool {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.enrolled || tx.committed || tx.rolled {
		return false
	}
	tx.enrolled = true
	return true
}

func (tx *UpdateTransaction) Unenroll() {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if !tx.committed && !tx.rolled {
		tx.enrolled = false
	}
}

func (tx *UpdateTransaction) ProposedDependencies() []string {
	return slices.Clone(tx.nextDeps)
}

func (tx *UpdateTransaction) ProposedMembers() []adapter.Outbound {
	return slices.Clone(tx.nextMembers)
}

func (tx *UpdateTransaction) RestoredDependencies() []string {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	return slices.Clone(tx.prevDeps)
}

func (tx *UpdateTransaction) RestoredMembers() []adapter.Outbound {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	members := make([]adapter.Outbound, 0, len(tx.prevOrdered))
	for _, ls := range tx.prevOrdered {
		if ls != nil && ls.outbound != nil {
			members = append(members, ls.outbound)
		}
	}
	return members
}

func (tx *UpdateTransaction) ResolveOutbound(tag string) (adapter.Outbound, bool) {
	if tx.resolve != nil {
		if out, ok := tx.resolve(tag); ok && out != nil {
			return out, true
		}
	}
	if tx.group != nil && tx.group.outboundMgr != nil {
		return tx.group.outboundMgr.Outbound(tag)
	}
	return nil, false
}

func (tx *UpdateTransaction) PreflightStandaloneCommit() error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.enrolled {
		return group.ErrMembershipInvalid
	}
	if tx.committed || tx.rolled {
		return group.ErrMembershipFinished
	}
	return nil
}

func (tx *UpdateTransaction) PreflightStandaloneRollback() (bool, error) {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.enrolled {
		return false, group.ErrMembershipInvalid
	}
	if tx.rolled {
		return false, nil
	}
	if !tx.committed {
		tx.rolled = true
		return false, nil
	}
	return true, nil
}

func (tx *UpdateTransaction) NotifyReferences() {
	tx.group.notifyReferences()
}

func (tx *UpdateTransaction) canHonorPinnedExitLocked(pinnedExit, network string) bool {
	if pinnedExit == "" {
		return true
	}
	for _, tag := range tx.nextParams.options.Outbounds {
		if tx.nextParams.options.FailureDomains[tag].Exit != pinnedExit {
			continue
		}
		if out := tx.nextResolved[tag]; out != nil && supportsNetwork(out, network) {
			return true
		}
	}
	return false
}

// PreflightCommitLocked validates transaction state, group revision, and
// required exit-pin invariants while Group.mu is already held, without
// mutating any state.
func (tx *UpdateTransaction) PreflightCommitLocked(enrolled bool) error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.enrolled != enrolled {
		return group.ErrMembershipInvalid
	}
	if tx.committed || tx.rolled {
		return group.ErrMembershipFinished
	}
	if tx.group.membershipRevision != tx.expectedRevision {
		return group.ErrMembershipConflict
	}
	if !tx.nextParams.allowExitDeg {
		pinTCP := tx.group.requiredExitLocked(N.NetworkTCP)
		pinUDP := tx.group.requiredExitLocked(N.NetworkUDP)
		if !tx.canHonorPinnedExitLocked(pinTCP, N.NetworkTCP) {
			return group.ErrMembershipInvalid
		}
		if !tx.canHonorPinnedExitLocked(pinUDP, N.NetworkUDP) {
			return group.ErrMembershipInvalid
		}
	}
	return nil
}

// ApplyCommitLocked infallibly publishes the validated update while Group.mu
// is already held after PreflightCommitLocked succeeded.
func (tx *UpdateTransaction) ApplyCommitLocked() {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	g := tx.group

	tx.prevParams = g.captureParamsLocked()
	tx.prevDeps = slices.Clone(g.dependencyTags.Load())
	tx.prevTags = slices.Clone(g.tags)
	tx.prevLeaves = maps.Clone(g.leaves)
	tx.prevOrdered = slices.Clone(g.orderedLeaves)
	tx.prevSelectedTCP = g.selectedTCP
	tx.prevSelectedUDP = g.selectedUDP
	tx.prevPinnedTCP = g.pinnedExitTCP
	tx.prevPinnedUDP = g.pinnedExitUDP
	tx.prevSticky = maps.Clone(g.sticky)
	if tx.prevSticky == nil {
		tx.prevSticky = make(map[string]stickyEntry)
	}

	prevExitTCP := g.requiredExitLocked(N.NetworkTCP)
	prevExitUDP := g.requiredExitLocked(N.NetworkUDP)
	if prevExitTCP == "" && g.selectedTCP != nil {
		prevExitTCP = g.selectedTCP.domains.Exit
	}
	if prevExitUDP == "" && g.selectedUDP != nil {
		prevExitUDP = g.selectedUDP.domains.Exit
	}
	probePolicyChanged := g.probeURL != tx.nextParams.probeURL || g.probeTimeout != tx.nextParams.probeTimeout
	scheduleChanged := probePolicyChanged ||
		g.probeInterval != tx.nextParams.probeInterval ||
		g.fullRankInt != tx.nextParams.fullRankInt ||
		g.idleTimeout != tx.nextParams.idleTimeout ||
		g.lazyTiers != tx.nextParams.lazyTiers

	nextTags := slices.Clone(tx.nextParams.options.Outbounds)
	nextLeaves := make(map[string]*leafState, len(nextTags))
	nextOrdered := make([]*leafState, 0, len(nextTags))
	for _, tag := range nextTags {
		out := tx.nextResolved[tag]
		nextTier := tx.nextParams.options.Tiers[tag]
		nextDomains := tx.nextParams.options.FailureDomains[tag]
		if existing, ok := g.leaves[tag]; ok && existing.outbound == out && existing.tier == nextTier && existing.domains == nextDomains {
			nextLeaves[tag] = existing
			nextOrdered = append(nextOrdered, existing)
			continue
		}
		g.nextActivationGen++
		ls := &leafState{
			tag:           tag,
			outbound:      out,
			tier:          nextTier,
			domains:       nextDomains,
			inflight:      new(atomic.Int64),
			activationGen: g.nextActivationGen,
		}
		ls.tcp.postWriteHosts = make(map[string]time.Time)
		ls.udp.postWriteHosts = make(map[string]time.Time)
		if existing, ok := g.leaves[tag]; ok && existing.outbound == out {
			ls.lastRemoteIP = existing.lastRemoteIP
			ls.tcp = existing.tcp
			ls.udp = existing.udp
			// Share inflight accounting across metadata edits for the same outbound
			// so sticky spill limits remain accurate while prior flows stay open.
			if existing.inflight != nil {
				ls.inflight = existing.inflight
			}
			// Any in-flight confirmation probe holds the replaced pointer and will be
			// ignored on completion, so clear confirmToken on the cloned leafState.
			ls.tcp.confirmToken = 0
			ls.udp.confirmToken = 0
			ls.tcp.postWriteHosts = maps.Clone(existing.tcp.postWriteHosts)
			ls.udp.postWriteHosts = maps.Clone(existing.udp.postWriteHosts)
			if ls.tcp.postWriteHosts == nil {
				ls.tcp.postWriteHosts = make(map[string]time.Time)
			}
			if ls.udp.postWriteHosts == nil {
				ls.udp.postWriteHosts = make(map[string]time.Time)
			}
		}
		nextLeaves[tag] = ls
		nextOrdered = append(nextOrdered, ls)
	}

	// Advance activationGen and clear confirmToken on any retired/replaced leaf
	// pointers so an in-flight probe captured before retirement can never apply
	// even if rollback later restores that pointer.
	for tag, prev := range tx.prevLeaves {
		if nextLeaves[tag] != prev {
			g.nextActivationGen++
			prev.activationGen = g.nextActivationGen
			prev.tcp.confirmToken = 0
			prev.udp.confirmToken = 0
		}
	}

	g.applyParamsLocked(tx.nextParams)
	if probePolicyChanged {
		g.probePolicyGen++
	}
	g.tags = nextTags
	g.leaves = nextLeaves
	g.orderedLeaves = nextOrdered
	g.dependencyTags.Store(slices.Clone(tx.nextDeps))

	// Preserve TCP and UDP active selections independently across unchanged or
	// metadata-edited leaves (same outbound, tier, and exit domain); re-select
	// any missing network within the carried exit pin when fail-closed.
	now := g.now()
	if prevTCP := g.selectedTCP; prevTCP != nil {
		if kept, ok := nextLeaves[prevTCP.tag]; ok &&
			kept.outbound == prevTCP.outbound &&
			kept.tier == prevTCP.tier &&
			kept.domains.Exit == prevTCP.domains.Exit &&
			supportsNetwork(kept.outbound, N.NetworkTCP) {
			g.selectedTCP = kept
		} else {
			g.selectedTCP = nil
		}
	}
	if prevUDP := g.selectedUDP; prevUDP != nil {
		if kept, ok := nextLeaves[prevUDP.tag]; ok &&
			kept.outbound == prevUDP.outbound &&
			kept.tier == prevUDP.tier &&
			kept.domains.Exit == prevUDP.domains.Exit &&
			supportsNetwork(kept.outbound, N.NetworkUDP) {
			g.selectedUDP = kept
		} else {
			g.selectedUDP = nil
		}
	}
	if g.selectedTCP == nil {
		g.selectedTCP = g.selectReplacementForExitLocked(N.NetworkTCP, prevExitTCP, now)
	}
	if g.selectedUDP == nil {
		g.selectedUDP = g.selectReplacementForExitLocked(N.NetworkUDP, prevExitUDP, now)
	}

	// Prune sticky entries referencing removed leaves only; per-network exit
	// contracts are enforced on lookup by chooseForRouteLocked so TCP exit pins
	// never discard valid UDP destination stickiness.
	for dest, entry := range g.sticky {
		if _, exists := nextLeaves[entry.tag]; !exists {
			delete(g.sticky, dest)
		}
	}

	g.membershipRevision++
	tx.committed = true
	if scheduleChanged {
		g.wakeProbeLoop()
	}
}

// Commit atomically applies the new member set and runtime tuning parameters
// under the global topology barrier and Group.mu while preserving live
// EWMA/health for unchanged leaves.
func (tx *UpdateTransaction) Commit() error {
	return group.CommitParticipantStandalone(tx)
}

// PreflightRollbackLocked verifies ownership and that no newer update
// superseded this transaction before restoring prior state.
func (tx *UpdateTransaction) PreflightRollbackLocked(enrolled bool) error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.enrolled != enrolled {
		return group.ErrMembershipInvalid
	}
	if tx.rolled || !tx.committed {
		return group.ErrMembershipFinished
	}
	if tx.group.membershipRevision != tx.expectedRevision+1 {
		return group.ErrMembershipConflict
	}
	return nil
}

// ApplyRollbackLocked infallibly restores the exact pre-commit member set and
// parameters while Group.mu is already held after PreflightRollbackLocked.
func (tx *UpdateTransaction) ApplyRollbackLocked() {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.rolled {
		return
	}
	tx.rolled = true
	if !tx.committed {
		return
	}
	g := tx.group
	probePolicyChanged := g.probeURL != tx.prevParams.probeURL || g.probeTimeout != tx.prevParams.probeTimeout
	scheduleChanged := probePolicyChanged ||
		g.probeInterval != tx.prevParams.probeInterval ||
		g.fullRankInt != tx.prevParams.fullRankInt ||
		g.idleTimeout != tx.prevParams.idleTimeout ||
		g.lazyTiers != tx.prevParams.lazyTiers
	curLeaves := g.leaves
	g.applyParamsLocked(tx.prevParams)
	if probePolicyChanged {
		g.probePolicyGen++
	}
	// Advance activationGen on leaves retired by rollback AND on restored leaves
	// that were absent/replaced during the commit so probes captured before
	// retirement cannot become current again after restoration.
	for tag, cur := range curLeaves {
		if tx.prevLeaves[tag] != cur {
			g.nextActivationGen++
			cur.activationGen = g.nextActivationGen
			cur.tcp.confirmToken = 0
			cur.udp.confirmToken = 0
		}
	}
	for _, ls := range tx.prevOrdered {
		if curLeaves[ls.tag] != ls {
			g.nextActivationGen++
			ls.activationGen = g.nextActivationGen
			ls.tcp.confirmToken = 0
			ls.udp.confirmToken = 0
		}
	}
	g.tags = tx.prevTags
	g.leaves = tx.prevLeaves
	g.orderedLeaves = tx.prevOrdered
	g.selectedTCP = tx.prevSelectedTCP
	g.selectedUDP = tx.prevSelectedUDP
	g.pinnedExitTCP = tx.prevPinnedTCP
	g.pinnedExitUDP = tx.prevPinnedUDP
	g.sticky = tx.prevSticky
	g.dependencyTags.Store(slices.Clone(tx.prevDeps))
	g.membershipRevision++
	if scheduleChanged {
		g.wakeProbeLoop()
	}
}

// Rollback restores the exact pre-commit member set and parameters atomically.
func (tx *UpdateTransaction) Rollback() error {
	return group.RollbackParticipantStandalone(tx)
}
