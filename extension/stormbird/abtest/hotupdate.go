package abtest

import (
	"errors"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ group.MembershipParticipant = (*UpdateTransaction)(nil)

// ErrHotUpdateIneligible indicates an option change cannot be applied in place
// (e.g. telemetry storage directory/policy change) and must fall back to a
// structural engine reload.
var ErrHotUpdateIneligible = errors.New("ab_test hot update ineligible")

// UpdateTransaction represents a validated two-phase in-place update for an
// active ab_test group. Existing in-flight connections are never disrupted.
type UpdateTransaction struct {
	group            *Group
	mu               sync.Mutex
	enrolled         bool
	committed        bool
	rolled           bool
	expectedRevision uint64
	resolve          func(tag string) (adapter.Outbound, bool)

	nextOptions               Options
	nextDeps                  []string
	nextMembers               []adapter.Outbound
	nextExperimentID          string
	nextBucketBy              string
	nextSalt                  string
	nextGuardEnabled          bool
	nextGuardMinFlow          int
	nextGuardMaxErr           float64
	nextGuardCommonModeMargin float64
	nextGuardTTFB             float64
	nextGuardCooloff          time.Duration
	nextResolved              map[string]adapter.Outbound

	prevOptions               Options
	prevDeps                  []string
	prevExperimentID          string
	prevBucketBy              string
	prevSalt                  string
	prevGuardEnabled          bool
	prevGuardMinFlow          int
	prevGuardMaxErr           float64
	prevGuardCommonModeMargin float64
	prevGuardTTFB             float64
	prevGuardCooloff          time.Duration
	prevArms                  []*armState
	prevControl               *armState
	prevBaseline              *armState
}

// PrepareUpdate validates options and resolves all referenced arm outbounds
// without mutating the running group. Cross-group topology acyclicity is
// validated against the combined overlay in PrepareMembershipWithParticipants
// and authoritatively at Commit/Rollback under the global topology barrier so
// valid atomic dependency rewrites (e.g. swapping A->B to B->A) succeed.
func (g *Group) PrepareUpdate(options Options, resolve func(tag string) (adapter.Outbound, bool)) (*UpdateTransaction, error) {
	if resolve == nil {
		return nil, E.New("ab_test hot update requires outbound resolver")
	}
	if len(options.Arms) < 2 {
		return nil, E.New("ab_test requires at least 2 arms")
	}
	g.mu.RLock()
	curTelemetry := g.options.Telemetry
	expectedRev := g.membershipRevision
	g.mu.RUnlock()
	if !options.Telemetry.Equal(curTelemetry) {
		return nil, ErrHotUpdateIneligible
	}
	expID := options.ExperimentID
	if expID == "" {
		expID = g.Tag()
	}
	bucketBy := options.BucketBy
	if bucketBy == "" {
		bucketBy = "destination"
	}
	if bucketBy != "destination" && bucketBy != "connection" {
		return nil, E.New("unsupported ab_test bucket_by: ", bucketBy)
	}
	seenNames := make(map[string]struct{}, len(options.Arms))
	seenOutbounds := make(map[string]struct{}, len(options.Arms))
	resolved := make(map[string]adapter.Outbound, len(options.Arms))
	nextDeps := make([]string, 0, len(options.Arms))
	nextMembers := make([]adapter.Outbound, 0, len(options.Arms))
	totalWeight := 0
	ctrlName := options.ControlArm
	if ctrlName == "" {
		ctrlName = options.Arms[0].Name
	}
	baseName := options.BaselineArm
	if baseName == "" {
		baseName = ctrlName
	}
	hasCtrl, hasBase := false, false
	for _, a := range options.Arms {
		if a.Name == "" || a.Outbound == "" {
			return nil, E.New("ab_test arm requires non-empty name and outbound")
		}
		if a.Outbound == g.Tag() {
			return nil, E.New("ab_test arm cannot reference itself: ", g.Tag())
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
		out, ok := resolve(a.Outbound)
		if !ok || out == nil {
			return nil, E.New("ab_test outbound not found: ", a.Outbound)
		}
		resolved[a.Outbound] = out
		nextDeps = append(nextDeps, a.Outbound)
		nextMembers = append(nextMembers, out)
		totalWeight += a.Weight
		if a.Name == ctrlName {
			hasCtrl = true
		}
		if a.Name == baseName {
			hasBase = true
		}
	}
	if totalWeight <= 0 {
		return nil, E.New("ab_test total arm weight must be > 0")
	}
	if !hasCtrl {
		return nil, E.New("ab_test control_arm not found: ", ctrlName)
	}
	if !hasBase {
		return nil, E.New("ab_test baseline_arm not found: ", baseName)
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

	optsCopy := options
	optsCopy.Arms = slices.Clone(options.Arms)
	return &UpdateTransaction{
		group:                     g,
		expectedRevision:          expectedRev,
		resolve:                   resolve,
		nextOptions:               optsCopy,
		nextDeps:                  nextDeps,
		nextMembers:               nextMembers,
		nextExperimentID:          expID,
		nextBucketBy:              bucketBy,
		nextSalt:                  options.Salt,
		nextGuardEnabled:          guardEnabled,
		nextGuardMinFlow:          minFlows,
		nextGuardMaxErr:           maxErr,
		nextGuardCommonModeMargin: commonModeMargin,
		nextGuardTTFB:             ttfbRatio,
		nextGuardCooloff:          cooloff,
		nextResolved:              resolved,
	}, nil
}

// MembershipParticipant methods allow ab_test updates to publish atomically
// alongside tier_sticky and native groups under one global topology and lock
// barrier.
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
	members := make([]adapter.Outbound, 0, len(tx.prevArms))
	for _, a := range tx.prevArms {
		if a != nil && a.outbound != nil {
			members = append(members, a.outbound)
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

func (tx *UpdateTransaction) NotifyReferences() {
	tx.group.notifyReferences()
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

// PreflightCommitLocked validates ownership, transaction state, and group
// revision while Group.mu is already held, without mutating any state.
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
	return nil
}

// ApplyCommitLocked infallibly publishes the validated update while Group.mu
// is already held after PreflightCommitLocked succeeded.
func (tx *UpdateTransaction) ApplyCommitLocked() {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	g := tx.group

	tx.prevOptions = g.options
	tx.prevDeps = slices.Clone(g.dependencyTags.Load())
	tx.prevExperimentID = g.experimentID
	tx.prevBucketBy = g.bucketBy
	tx.prevSalt = g.salt
	tx.prevGuardEnabled = g.guardEnabled
	tx.prevGuardMinFlow = g.guardMinFlow
	tx.prevGuardMaxErr = g.guardMaxErr
	tx.prevGuardCommonModeMargin = g.guardCommonModeMargin
	tx.prevGuardTTFB = g.guardTTFB
	tx.prevGuardCooloff = g.guardCooloff
	tx.prevArms = slices.Clone(g.arms)
	tx.prevControl = g.control
	tx.prevBaseline = g.baseline

	var prevCtrlName, prevCtrlTag string
	var prevCtrlOut adapter.Outbound
	if g.control != nil {
		prevCtrlName, prevCtrlTag, prevCtrlOut = g.control.name, g.control.tag, g.control.outbound
	}
	prevBaseName, prevBaseTag, prevBaseOut := prevCtrlName, prevCtrlTag, prevCtrlOut
	if g.baseline != nil {
		prevBaseName, prevBaseTag, prevBaseOut = g.baseline.name, g.baseline.tag, g.baseline.outbound
	}

	ctrlName := tx.nextOptions.ControlArm
	if ctrlName == "" {
		ctrlName = tx.nextOptions.Arms[0].Name
	}
	baseName := tx.nextOptions.BaselineArm
	if baseName == "" {
		baseName = ctrlName
	}
	var nextCtrlTag, nextBaseTag string
	var nextCtrlOut, nextBaseOut adapter.Outbound
	for _, ao := range tx.nextOptions.Arms {
		if ao.Name == ctrlName {
			nextCtrlTag = ao.Outbound
			nextCtrlOut = tx.nextResolved[ao.Outbound]
		}
		if ao.Name == baseName {
			nextBaseTag = ao.Outbound
			nextBaseOut = tx.nextResolved[ao.Outbound]
		}
	}

	sameExperiment := g.experimentID == tx.nextExperimentID
	guardChanged := g.guardEnabled != tx.nextGuardEnabled ||
		g.guardMinFlow != tx.nextGuardMinFlow ||
		g.guardMaxErr != tx.nextGuardMaxErr ||
		g.guardCommonModeMargin != tx.nextGuardCommonModeMargin ||
		g.guardTTFB != tx.nextGuardTTFB ||
		g.guardCooloff != tx.nextGuardCooloff ||
		prevCtrlName != ctrlName ||
		prevCtrlTag != nextCtrlTag ||
		prevCtrlOut != nextCtrlOut ||
		prevBaseName != baseName ||
		prevBaseTag != nextBaseTag ||
		prevBaseOut != nextBaseOut
	existingByName := make(map[string]*armState, len(g.arms))
	for _, a := range g.arms {
		existingByName[a.name] = a
	}

	nextArms := make([]*armState, 0, len(tx.nextOptions.Arms))
	var nextCtrl, nextBase *armState
	for _, ao := range tx.nextOptions.Arms {
		nextOut := tx.nextResolved[ao.Outbound]
		as := &armState{
			name:     ao.Name,
			tag:      ao.Outbound,
			weight:   ao.Weight,
			outbound: nextOut,
			isCtrl:   ao.Name == ctrlName,
			acct:     &armAccounting{},
		}
		// Share monotonic lifetime counters and pending rollup buffers when
		// continuing the exact same experiment arm + concrete outbound instance,
		// while resetting guardrail windows, latency samples, and stale drains
		// whenever weight, guardrail policy, or effective outbound identities change.
		if sameExperiment {
			if prev, ok := existingByName[ao.Name]; ok && prev.tag == ao.Outbound && prev.outbound == nextOut {
				if prev.acct != nil {
					as.acct = prev.acct
				}
				if prev.weight == ao.Weight && !guardChanged {
					as.winOK = prev.winOK
					as.winErr = prev.winErr
					as.ewmaTTFB = prev.ewmaTTFB
					as.hasTTFB = prev.hasTTFB
					if len(prev.destTTFB) > 0 {
						as.destTTFB = make(map[string]destLatencySample, len(prev.destTTFB))
						for k, v := range prev.destTTFB {
							as.destTTFB[k] = v
						}
					}
					as.drainedUntil = prev.drainedUntil
					as.drainReason = prev.drainReason
				}
			}
		}
		nextArms = append(nextArms, as)
		if as.isCtrl {
			nextCtrl = as
		}
		if as.name == baseName {
			nextBase = as
		}
	}

	g.options = tx.nextOptions
	g.experimentID = tx.nextExperimentID
	g.bucketBy = tx.nextBucketBy
	g.salt = tx.nextSalt
	g.guardEnabled = tx.nextGuardEnabled
	g.guardMinFlow = tx.nextGuardMinFlow
	g.guardMaxErr = tx.nextGuardMaxErr
	g.guardCommonModeMargin = tx.nextGuardCommonModeMargin
	g.guardTTFB = tx.nextGuardTTFB
	g.guardCooloff = tx.nextGuardCooloff
	g.arms = nextArms
	g.control = nextCtrl
	g.baseline = nextBase
	g.dependencyTags.Store(slices.Clone(tx.nextDeps))
	g.membershipRevision++
	g.reconcileDrainTimerLocked()

	tx.committed = true
}

// Commit atomically applies the validated update under the global topology
// barrier and Group.mu.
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

// ApplyRollbackLocked infallibly restores the pre-commit guardrail/config state.
// Lifetime counters and pending rollup samples remain intact because arm.acct
// is shared by continuing arms and continues accumulating for temporarily absent
// or cross-experiment arms through the rollback window.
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
	g.options = tx.prevOptions
	g.experimentID = tx.prevExperimentID
	g.bucketBy = tx.prevBucketBy
	g.salt = tx.prevSalt
	g.guardEnabled = tx.prevGuardEnabled
	g.guardMinFlow = tx.prevGuardMinFlow
	g.guardMaxErr = tx.prevGuardMaxErr
	g.guardCommonModeMargin = tx.prevGuardCommonModeMargin
	g.guardTTFB = tx.prevGuardTTFB
	g.guardCooloff = tx.prevGuardCooloff
	g.arms = tx.prevArms
	g.control = tx.prevControl
	g.baseline = tx.prevBaseline
	g.dependencyTags.Store(slices.Clone(tx.prevDeps))
	g.membershipRevision++
	g.reconcileDrainTimerLocked()
}

// Rollback restores the pre-commit state atomically if committed.
func (tx *UpdateTransaction) Rollback() error {
	return group.RollbackParticipantStandalone(tx)
}
