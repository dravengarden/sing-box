package abtest

import (
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
)

// ErrHotUpdateIneligible indicates an option change cannot be applied in place
// (e.g. telemetry storage directory/policy change) and must fall back to a
// structural engine reload.
var ErrHotUpdateIneligible = errors.New("ab_test hot update ineligible")

// UpdateTransaction represents a validated two-phase in-place update for an
// active ab_test group. Existing in-flight connections are never disrupted.
type UpdateTransaction struct {
	group     *Group
	mu        sync.Mutex
	committed bool
	rolled    bool

	nextOptions      Options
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
// without mutating the running group.
func (g *Group) PrepareUpdate(options Options, resolve func(tag string) (adapter.Outbound, bool)) (*UpdateTransaction, error) {
	if resolve == nil {
		return nil, E.New("ab_test hot update requires outbound resolver")
	}
	if len(options.Arms) < 2 {
		return nil, E.New("ab_test requires at least 2 arms")
	}
	g.mu.RLock()
	curTelemetry := g.options.Telemetry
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
		out, ok := resolve(a.Outbound)
		if !ok || out == nil {
			return nil, E.New("ab_test outbound not found: ", a.Outbound)
		}
		resolved[a.Outbound] = out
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
		nextOptions:      optsCopy,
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

// Tag, TryLock, Unlock, CommitLocked, and RollbackLocked implement
// protocol/group.MembershipParticipant so ab_test updates publish atomically
// alongside tier_sticky and native groups under one lock barrier.
func (tx *UpdateTransaction) Tag() string   { return tx.group.Tag() }
func (tx *UpdateTransaction) TryLock() bool { return tx.group.mu.TryLock() }
func (tx *UpdateTransaction) Unlock()       { tx.group.mu.Unlock() }

// Commit atomically applies the validated update under Group.mu.
func (tx *UpdateTransaction) Commit() error {
	g := tx.group
	g.mu.Lock()
	defer g.mu.Unlock()
	return tx.CommitLocked()
}

// CommitLocked applies the validated update while Group.mu is already held by
// the caller (such as a multi-group MembershipTransaction).
func (tx *UpdateTransaction) CommitLocked() error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.committed || tx.rolled {
		return E.New("ab_test update transaction already finalized")
	}
	g := tx.group

	tx.prevOptions = g.options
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

	sameExperiment := g.experimentID == tx.nextExperimentID
	existingByName := make(map[string]*armState, len(g.arms))
	for _, a := range g.arms {
		existingByName[a.name] = a
	}
	ctrlName := tx.nextOptions.ControlArm
	if ctrlName == "" {
		ctrlName = tx.nextOptions.Arms[0].Name
	}
	baseName := tx.nextOptions.BaselineArm
	if baseName == "" {
		baseName = ctrlName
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
		// experiment arm, but reset the short guardrail window and stale drain
		// whenever arm weight or guardrail policy is reconfigured so pre-change
		// samples cannot immediately auto-drain a freshly ramped arm.
		guardChanged := g.guardEnabled != tx.nextGuardEnabled ||
			g.guardMinFlow != tx.nextGuardMinFlow ||
			g.guardMaxErr != tx.nextGuardMaxErr ||
			g.guardTTFB != tx.nextGuardTTFB ||
			g.guardCooloff != tx.nextGuardCooloff
		if sameExperiment {
			if prev, ok := existingByName[ao.Name]; ok && prev.tag == ao.Outbound {
				as.flowsOK = prev.flowsOK
				as.flowsErr = prev.flowsErr
				if prev.weight == ao.Weight && !guardChanged {
					as.winOK = prev.winOK
					as.winErr = prev.winErr
				}
				as.bytesRx = prev.bytesRx
				as.bytesTx = prev.bytesTx
				as.ewmaTTFB = prev.ewmaTTFB
				as.hasTTFB = prev.hasTTFB
				as.lastSampleAt = prev.lastSampleAt
				as.autoRollbacks = prev.autoRollbacks
				if len(prev.destTTFB) > 0 {
					as.destTTFB = make(map[string]destLatencySample, len(prev.destTTFB))
					for k, v := range prev.destTTFB {
						as.destTTFB[k] = v
					}
				}
				if prev.weight == ao.Weight {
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

	tx.committed = true
	return nil
}

// Rollback restores the pre-commit state atomically if committed.
func (tx *UpdateTransaction) Rollback() error {
	g := tx.group
	g.mu.Lock()
	defer g.mu.Unlock()
	return tx.RollbackLocked()
}

// RollbackLocked restores the pre-commit state while Group.mu is already held.
func (tx *UpdateTransaction) RollbackLocked() error {
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if tx.rolled {
		return nil
	}
	tx.rolled = true
	if !tx.committed {
		return nil
	}
	g := tx.group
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
	return nil
}
