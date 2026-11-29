package abtest

import (
	"errors"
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

	nextOptions      Options
	nextDeps         []string
	nextMembers      []adapter.Outbound
	nextExperimentID string
	nextBucketBy     string
	nextSalt         string
	nextGuardEnabled bool
	nextGuardMinFlow int
	nextGuardMaxErr  float64
	nextGuardTTFB    float64
	nextGuardCooloff time.Duration
	nextResolved     map[string]adapter.Outbound

	prevOptions      Options
	prevDeps         []string
	prevExperimentID string
	prevBucketBy     string
	prevSalt         string
	prevGuardEnabled bool
	prevGuardMinFlow int
	prevGuardMaxErr  float64
	prevGuardTTFB    float64
	prevGuardCooloff time.Duration
	prevArms         []*armState
	prevControl      *armState
	prevBaseline     *armState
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
	if options.Telemetry != curTelemetry {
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
		group:            g,
		expectedRevision: expectedRev,
		resolve:          resolve,
		nextOptions:      optsCopy,
		nextDeps:         nextDeps,
		nextMembers:      nextMembers,
		nextExperimentID: expID,
		nextBucketBy:     bucketBy,
		nextSalt:         options.Salt,
		nextGuardEnabled: guardEnabled,
		nextGuardMinFlow: minFlows,
		nextGuardMaxErr:  maxErr,
		nextGuardTTFB:    ttfbRatio,
		nextGuardCooloff: cooloff,
		nextResolved:     resolved,
	}, nil
}

// MembershipParticipant methods allow ab_test updates to publish atomically
// alongside tier_sticky and native groups under one global topology and lock
// barrier.
func (tx *UpdateTransaction) Tag() string   { return tx.group.Tag() }
func (tx *UpdateTransaction) Lock()         { tx.group.mu.Lock() }
func (tx *UpdateTransaction) TryLock() bool { return tx.group.mu.TryLock() }
func (tx *UpdateTransaction) Unlock()       { tx.group.mu.Unlock() }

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
	if tx.resolve == nil {
		return nil, false
	}
	return tx.resolve(tag)
}

func (tx *UpdateTransaction) NotifyReferences() {
	tx.group.notifyReferences()
}

// PreflightCommitLocked validates transaction state and group revision while
// Group.mu is already held, without mutating any state.
func (tx *UpdateTransaction) PreflightCommitLocked() error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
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
	tx.prevGuardTTFB = g.guardTTFB
	tx.prevGuardCooloff = g.guardCooloff
	tx.prevArms = slices.Clone(g.arms)
	tx.prevControl = g.control
	tx.prevBaseline = g.baseline

	prevCtrlName, prevCtrlTag := "", ""
	if g.control != nil {
		prevCtrlName, prevCtrlTag = g.control.name, g.control.tag
	}
	prevBaseName, prevBaseTag := prevCtrlName, prevCtrlTag
	if g.baseline != nil {
		prevBaseName, prevBaseTag = g.baseline.name, g.baseline.tag
	}

	ctrlName := tx.nextOptions.ControlArm
	if ctrlName == "" {
		ctrlName = tx.nextOptions.Arms[0].Name
	}
	baseName := tx.nextOptions.BaselineArm
	if baseName == "" {
		baseName = ctrlName
	}
	nextCtrlTag, nextBaseTag := "", ""
	for _, ao := range tx.nextOptions.Arms {
		if ao.Name == ctrlName {
			nextCtrlTag = ao.Outbound
		}
		if ao.Name == baseName {
			nextBaseTag = ao.Outbound
		}
	}

	sameExperiment := g.experimentID == tx.nextExperimentID
	guardChanged := g.guardEnabled != tx.nextGuardEnabled ||
		g.guardMinFlow != tx.nextGuardMinFlow ||
		g.guardMaxErr != tx.nextGuardMaxErr ||
		g.guardTTFB != tx.nextGuardTTFB ||
		g.guardCooloff != tx.nextGuardCooloff ||
		prevCtrlName != ctrlName ||
		prevCtrlTag != nextCtrlTag ||
		prevBaseName != baseName ||
		prevBaseTag != nextBaseTag
	existingByName := make(map[string]*armState, len(g.arms))
	for _, a := range g.arms {
		existingByName[a.name] = a
	}

	nextArms := make([]*armState, 0, len(tx.nextOptions.Arms))
	var nextCtrl, nextBase *armState
	for _, ao := range tx.nextOptions.Arms {
		as := &armState{
			name:     ao.Name,
			tag:      ao.Outbound,
			weight:   ao.Weight,
			outbound: tx.nextResolved[ao.Outbound],
			isCtrl:   ao.Name == ctrlName,
		}
		// Preserve monotonic lifetime counters when continuing the exact same
		// experiment arm, but reset guardrail windows, latency samples, and stale
		// drains whenever arm weight, guardrail policy, or effective baseline /
		// control identity changes.
		if sameExperiment {
			if prev, ok := existingByName[ao.Name]; ok && prev.tag == ao.Outbound {
				as.flowsOK = prev.flowsOK
				as.flowsErr = prev.flowsErr
				as.bytesRx = prev.bytesRx
				as.bytesTx = prev.bytesTx
				as.lastSampleAt = prev.lastSampleAt
				as.autoRollbacks = prev.autoRollbacks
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
	g.guardTTFB = tx.nextGuardTTFB
	g.guardCooloff = tx.nextGuardCooloff
	g.arms = nextArms
	g.control = nextCtrl
	g.baseline = nextBase
	g.dependencyTags.Store(slices.Clone(tx.nextDeps))
	g.membershipRevision++

	tx.committed = true
}

// Commit atomically applies the validated update under the global topology
// barrier and Group.mu.
func (tx *UpdateTransaction) Commit() error {
	return group.CommitParticipantStandalone(tx, func() error {
		tx.mu.Lock()
		defer tx.mu.Unlock()
		if tx.enrolled {
			return group.ErrMembershipInvalid
		}
		if tx.committed || tx.rolled {
			return group.ErrMembershipFinished
		}
		return nil
	})
}

// PreflightRollbackLocked verifies that no newer update superseded this
// transaction before restoring prior state.
func (tx *UpdateTransaction) PreflightRollbackLocked() error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.enrolled {
		if tx.rolled || !tx.committed {
			return group.ErrMembershipFinished
		}
		if tx.group.membershipRevision != tx.expectedRevision+1 {
			return group.ErrMembershipConflict
		}
		return nil
	}
	if tx.rolled || !tx.committed {
		return nil
	}
	if tx.group.membershipRevision != tx.expectedRevision+1 {
		return group.ErrMembershipConflict
	}
	return nil
}

// ApplyRollbackLocked infallibly restores the pre-commit guardrail/config state
// while preserving monotonic lifetime counters accumulated on continuing arms.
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
	if g.experimentID == tx.prevExperimentID {
		liveByName := make(map[string]*armState, len(g.arms))
		for _, live := range g.arms {
			liveByName[live.name] = live
		}
		for _, saved := range tx.prevArms {
			live, ok := liveByName[saved.name]
			if !ok || live.tag != saved.tag {
				continue
			}
			if live.flowsOK > saved.flowsOK {
				saved.flowsOK = live.flowsOK
			}
			if live.flowsErr > saved.flowsErr {
				saved.flowsErr = live.flowsErr
			}
			if live.bytesRx > saved.bytesRx {
				saved.bytesRx = live.bytesRx
			}
			if live.bytesTx > saved.bytesTx {
				saved.bytesTx = live.bytesTx
			}
			if live.autoRollbacks > saved.autoRollbacks {
				saved.autoRollbacks = live.autoRollbacks
			}
			if live.lastSampleAt.After(saved.lastSampleAt) {
				saved.lastSampleAt = live.lastSampleAt
			}
		}
	}
	g.options = tx.prevOptions
	g.experimentID = tx.prevExperimentID
	g.bucketBy = tx.prevBucketBy
	g.salt = tx.prevSalt
	g.guardEnabled = tx.prevGuardEnabled
	g.guardMinFlow = tx.prevGuardMinFlow
	g.guardMaxErr = tx.prevGuardMaxErr
	g.guardTTFB = tx.prevGuardTTFB
	g.guardCooloff = tx.prevGuardCooloff
	g.arms = tx.prevArms
	g.control = tx.prevControl
	g.baseline = tx.prevBaseline
	g.dependencyTags.Store(slices.Clone(tx.prevDeps))
	g.membershipRevision++
}

// Rollback restores the pre-commit state atomically if committed.
func (tx *UpdateTransaction) Rollback() error {
	return group.RollbackParticipantStandalone(tx, func() (bool, error) {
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
	})
}
