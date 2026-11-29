package group

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	ErrMembershipInvalid  = errors.New("invalid flat group membership update")
	ErrMembershipConflict = errors.New("group membership changed since preparation")
	ErrMembershipFinished = errors.New("group membership transaction is finished")

	// membershipTopologyMu serializes participant enrollment, live topology cycle
	// validation, and state publication/rollback across both standalone additive
	// updates and mixed transactions.
	// Strict lock order: transaction.access -> membershipTopologyMu -> per-group
	// locks (tag order) -> participant transaction mutex. Data-plane paths never
	// acquire membershipTopologyMu.
	membershipTopologyMu sync.Mutex
)

// MembershipUpdate changes only a started native group's flat member list.
// The caller owns preparation, health checks, manager lookup registration, and
// eventual draining/closure of leaf outbounds. This API never closes leaves or
// interrupts established connections. Existing group objects retain their
// concrete type, so cached DNS detours and Clash API selectors remain valid.
type MembershipUpdate struct {
	Group   adapter.OutboundGroup
	Members []adapter.Outbound
	// Fallback is used only if a selector's current member is removed. Empty
	// selects its configured default (or first member when no default exists).
	Fallback string
	// URLTest fallbacks are independently checked for network support and used
	// only when the previous selection is removed or no longer supports it.
	FallbackTCP string
	FallbackUDP string
}

type membershipChange struct {
	tag          string
	groupObj     adapter.Outbound
	selector     *Selector
	urltest      *URLTestGroup
	outboundMgr  adapter.OutboundManager
	history      *urltest.HistoryStorage
	access       *sync.RWMutex
	revision     *uint64
	expected     uint64
	members      []adapter.Outbound
	byTag        map[string]adapter.Outbound
	tags         []string
	fallback     string
	fallbackTCP  string
	fallbackUDP  string
	dependencies *common.TypedValue[[]string]

	oldMembers []adapter.Outbound
	oldByTag   map[string]adapter.Outbound
	oldTags    []string
	oldTCP     adapter.Outbound
	oldUDP     adapter.Outbound
}

// MembershipParticipant lets additive outbound groups (such as tier_sticky and
// ab_test) join a MembershipTransaction so all native and additive groups
// acquire locks together in deterministic tag order, validate ownership,
// revisions, and preflight invariants before mutating anything, and publish or
// roll back atomically under one data-plane barrier.
type MembershipParticipant interface {
	Tag() string
	Group() adapter.Outbound
	Lock()
	TryLock() bool
	Unlock()
	Enroll() bool
	Unenroll()
	ProposedDependencies() []string
	ProposedMembers() []adapter.Outbound
	RestoredDependencies() []string
	RestoredMembers() []adapter.Outbound
	ResolveOutbound(tag string) (adapter.Outbound, bool)
	PreflightStandaloneCommit() error
	PreflightStandaloneRollback() (bool, error)
	PreflightCommitLocked(enrolled bool) error
	ApplyCommitLocked()
	PreflightRollbackLocked(enrolled bool) error
	ApplyRollbackLocked()
	NotifyReferences()
}

type membershipLockable struct {
	tag     string
	tryLock func() bool
	unlock  func()
}

type MembershipTransaction struct {
	access       sync.Mutex
	changes      []*membershipChange
	participants []MembershipParticipant
	lockables    []membershipLockable
	committed    bool
	finished     bool
	rolledBack   bool
}

func PrepareMembership(updates []MembershipUpdate) (*MembershipTransaction, error) {
	return PrepareMembershipWithParticipants(updates, nil)
}

func PrepareMembershipWithParticipants(updates []MembershipUpdate, participants []MembershipParticipant) (*MembershipTransaction, error) {
	if len(updates) == 0 && len(participants) == 0 {
		return nil, ErrMembershipInvalid
	}
	transaction := &MembershipTransaction{}
	seen := make(map[string]bool)
	for _, update := range updates {
		switch value := update.Group.(type) {
		case *Selector:
			if value == nil {
				return nil, ErrMembershipInvalid
			}
		case *URLTest:
			if value == nil {
				return nil, ErrMembershipInvalid
			}
		default:
			return nil, ErrMembershipInvalid
		}
		if update.Group == nil || update.Group.Tag() == "" || seen[update.Group.Tag()] || len(update.Members) == 0 {
			return nil, ErrMembershipInvalid
		}
		seen[update.Group.Tag()] = true
		change := &membershipChange{
			tag:         update.Group.Tag(),
			members:     slices.Clone(update.Members),
			byTag:       make(map[string]adapter.Outbound),
			fallback:    update.Fallback,
			fallbackTCP: update.FallbackTCP,
			fallbackUDP: update.FallbackUDP,
		}
		for _, member := range change.members {
			if member == nil || member.Tag() == "" || change.byTag[member.Tag()] != nil {
				return nil, ErrMembershipInvalid
			}
			if _, nested := member.(adapter.OutboundGroup); nested {
				return nil, ErrMembershipInvalid
			}
			change.byTag[member.Tag()] = member
			change.tags = append(change.tags, member.Tag())
		}
		switch group := update.Group.(type) {
		case *Selector:
			if update.FallbackTCP != "" || update.FallbackUDP != "" {
				return nil, ErrMembershipInvalid
			}
			change.groupObj = group
			change.selector = group
			change.outboundMgr = group.outbound
			change.history = group.history
			change.access = &group.membershipAccess
			change.revision = &group.membershipRevision
			change.dependencies = &group.dependencyTags
		case *URLTest:
			if group.group == nil || update.Fallback != "" {
				return nil, ErrMembershipInvalid
			}
			change.groupObj = group
			change.urltest = group.group
			change.outboundMgr = group.outbound
			if change.outboundMgr == nil {
				change.outboundMgr = group.group.outbound
			}
			change.history = group.group.history
			change.access = &group.group.updateAccess
			change.revision = &group.group.membershipRevision
			change.dependencies = &group.dependencyTags
		default:
			return nil, ErrMembershipInvalid
		}
		change.access.RLock()
		valid := change.validateLocked()
		change.expected = *change.revision
		change.access.RUnlock()
		if !valid {
			return nil, ErrMembershipInvalid
		}
		transaction.changes = append(transaction.changes, change)
	}
	for _, participant := range participants {
		if participant == nil || participant.Tag() == "" || seen[participant.Tag()] {
			return nil, ErrMembershipInvalid
		}
		seen[participant.Tag()] = true
		transaction.participants = append(transaction.participants, participant)
	}
	slices.SortFunc(transaction.changes, func(a, b *membershipChange) int {
		if a.tag < b.tag {
			return -1
		}
		return 1
	})
	transaction.lockables = make([]membershipLockable, 0, len(transaction.changes)+len(transaction.participants))
	for _, change := range transaction.changes {
		mu := change.access
		transaction.lockables = append(transaction.lockables, membershipLockable{
			tag:     change.tag,
			tryLock: mu.TryLock,
			unlock:  mu.Unlock,
		})
	}
	for _, participant := range transaction.participants {
		p := participant
		transaction.lockables = append(transaction.lockables, membershipLockable{
			tag:     p.Tag(),
			tryLock: p.TryLock,
			unlock:  p.Unlock,
		})
	}
	slices.SortFunc(transaction.lockables, func(a, b membershipLockable) int {
		if a.tag < b.tag {
			return -1
		}
		return 1
	})

	// Serialize enrollment with standalone commits/rollbacks and topology cycle
	// validation under membershipTopologyMu so a participant cannot concurrently
	// publish standalone while being enrolled in a mixed transaction.
	membershipTopologyMu.Lock()
	enrolled := make([]MembershipParticipant, 0, len(transaction.participants))
	unenrollAll := func() {
		for _, p := range enrolled {
			p.Unenroll()
		}
	}
	for _, participant := range transaction.participants {
		if !participant.Enroll() {
			unenrollAll()
			membershipTopologyMu.Unlock()
			return nil, ErrMembershipInvalid
		}
		enrolled = append(enrolled, participant)
	}
	if hasDependencyCycleWithOverlay(transaction.changes, transaction.participants, false) {
		unenrollAll()
		membershipTopologyMu.Unlock()
		return nil, ErrMembershipInvalid
	}
	membershipTopologyMu.Unlock()
	return transaction, nil
}

func (change *membershipChange) validateLocked() bool {
	var previous []adapter.Outbound
	if selector := change.selector; selector != nil {
		if selector.selected.Load() == nil || len(selector.outbounds) == 0 {
			return false
		}
		for _, member := range selector.outbounds {
			previous = append(previous, member)
		}
		if selector.defaultTag != "" && change.byTag[selector.defaultTag] == nil {
			return false
		}
		if change.fallback == "" {
			change.fallback = selector.defaultTag
			if change.fallback == "" {
				change.fallback = change.tags[0]
			}
		}
		if change.byTag[change.fallback] == nil {
			return false
		}
	} else {
		previous = change.urltest.outbounds
		for network, tag := range map[string]string{N.NetworkTCP: change.fallbackTCP, N.NetworkUDP: change.fallbackUDP} {
			if tag != "" && (change.byTag[tag] == nil || !slices.Contains(change.byTag[tag].Network(), network)) {
				return false
			}
		}
	}
	for _, member := range previous {
		if _, nested := member.(adapter.OutboundGroup); nested {
			return false
		}
	}
	return true
}

func lockTopology(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if membershipTopologyMu.TryLock() {
			return nil
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (transaction *MembershipTransaction) lockGroups(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		locked := 0
		for _, lockable := range transaction.lockables {
			if !lockable.tryLock() {
				break
			}
			locked++
		}
		if locked == len(transaction.lockables) {
			if err := ctx.Err(); err != nil {
				transaction.unlockGroups()
				return err
			}
			return nil
		}
		for i := locked - 1; i >= 0; i-- {
			transaction.lockables[i].unlock()
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (transaction *MembershipTransaction) unlockGroups() {
	for _, lockable := range slices.Backward(transaction.lockables) {
		lockable.unlock()
	}
}

func collectMembershipNotifiers(changes []*membershipChange, participants []MembershipParticipant) func() {
	histories := make([]*urltest.HistoryStorage, 0, len(changes))
	for _, change := range changes {
		if change.history != nil && !slices.Contains(histories, change.history) {
			histories = append(histories, change.history)
		}
	}
	parts := slices.Clone(participants)
	return func() {
		for _, h := range histories {
			h.NotifyUpdated()
		}
		for _, p := range parts {
			p.NotifyReferences()
		}
	}
}

func (transaction *MembershipTransaction) Commit(ctx context.Context) error {
	if err := transaction.lock(ctx); err != nil {
		return err
	}
	if transaction.finished {
		transaction.access.Unlock()
		return ErrMembershipFinished
	}
	if transaction.committed {
		transaction.access.Unlock()
		return nil
	}
	if err := lockTopology(ctx); err != nil {
		transaction.access.Unlock()
		return err
	}
	if hasDependencyCycleWithOverlay(transaction.changes, transaction.participants, false) {
		membershipTopologyMu.Unlock()
		transaction.access.Unlock()
		return ErrMembershipInvalid
	}
	if err := transaction.lockGroups(ctx); err != nil {
		membershipTopologyMu.Unlock()
		transaction.access.Unlock()
		return err
	}
	// Phase 1 (preflight): verify every native and additive ownership, revision,
	// and invariant while all locks are held before mutating any state.
	for _, change := range transaction.changes {
		if *change.revision != change.expected {
			transaction.unlockGroups()
			membershipTopologyMu.Unlock()
			transaction.access.Unlock()
			return ErrMembershipConflict
		}
	}
	for _, participant := range transaction.participants {
		if err := participant.PreflightCommitLocked(true); err != nil {
			transaction.unlockGroups()
			membershipTopologyMu.Unlock()
			transaction.access.Unlock()
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		transaction.unlockGroups()
		membershipTopologyMu.Unlock()
		transaction.access.Unlock()
		return err
	}
	// Phase 2 (infallible apply): all checks passed under the global lock barrier.
	for _, change := range transaction.changes {
		change.oldTags = change.dependencies.Load()
		if selector := change.selector; selector != nil {
			change.oldTags, change.oldByTag, change.oldTCP = selector.tags, selector.outbounds, selector.selected.Load()
			change.oldMembers = make([]adapter.Outbound, 0, len(selector.tags))
			for _, tag := range selector.tags {
				if member := selector.outbounds[tag]; member != nil {
					change.oldMembers = append(change.oldMembers, member)
				}
			}
			selector.tags, selector.outbounds = change.tags, change.byTag
			selected := change.byTag[change.oldTCP.Tag()]
			if selected == nil {
				selected = change.byTag[change.fallback]
			}
			selector.selected.Store(selected)
		} else {
			group := change.urltest
			change.oldMembers, change.oldTCP, change.oldUDP = group.outbounds, group.selectedOutboundTCP.Load(), group.selectedOutboundUDP.Load()
			group.outbounds = change.members
			nextTCP := retainedMember(change.byTag, change.oldTCP, N.NetworkTCP)
			nextUDP := retainedMember(change.byTag, change.oldUDP, N.NetworkUDP)
			group.selectedOutboundTCP.Store(nextTCP)
			group.selectedOutboundUDP.Store(nextUDP)
			if nextTCP == nil {
				nextTCP = change.byTag[change.fallbackTCP]
				if nextTCP == nil {
					nextTCP, _ = group.selectLocked(N.NetworkTCP)
				}
				group.selectedOutboundTCP.Store(nextTCP)
			}
			if nextUDP == nil {
				nextUDP = change.byTag[change.fallbackUDP]
				if nextUDP == nil {
					nextUDP, _ = group.selectLocked(N.NetworkUDP)
				}
				group.selectedOutboundUDP.Store(nextUDP)
			}
		}
		change.dependencies.Store(change.tags)
		*change.revision++
	}
	for _, participant := range transaction.participants {
		participant.ApplyCommitLocked()
	}
	transaction.committed = true
	notify := collectMembershipNotifiers(transaction.changes, transaction.participants)
	transaction.unlockGroups()
	membershipTopologyMu.Unlock()
	transaction.access.Unlock()
	notify()
	return nil
}

func retainedMember(members map[string]adapter.Outbound, previous adapter.Outbound, network string) adapter.Outbound {
	if previous == nil {
		return nil
	}
	member := members[previous.Tag()]
	if member == nil || !slices.Contains(member.Network(), network) {
		return nil
	}
	return member
}

func (transaction *MembershipTransaction) Rollback(ctx context.Context) error {
	if err := transaction.lock(ctx); err != nil {
		return err
	}
	if transaction.rolledBack {
		transaction.access.Unlock()
		return nil
	}
	if transaction.finished {
		transaction.access.Unlock()
		return ErrMembershipFinished
	}
	if err := lockTopology(ctx); err != nil {
		transaction.access.Unlock()
		return err
	}
	if !transaction.committed {
		// Pre-commit abort: release ownership of untouched participants under the
		// same topology lock used by Enroll so they can be committed standalone or
		// enrolled in another mixed transaction.
		for _, participant := range transaction.participants {
			participant.Unenroll()
		}
		transaction.changes = nil
		transaction.participants = nil
		transaction.lockables = nil
		transaction.finished = true
		transaction.rolledBack = true
		membershipTopologyMu.Unlock()
		transaction.access.Unlock()
		return nil
	}
	if hasDependencyCycleWithOverlay(transaction.changes, transaction.participants, true) {
		membershipTopologyMu.Unlock()
		transaction.access.Unlock()
		return ErrMembershipInvalid
	}
	if err := transaction.lockGroups(ctx); err != nil {
		membershipTopologyMu.Unlock()
		transaction.access.Unlock()
		return err
	}
	// Phase 1 (preflight): verify every native AND additive ownership and revision
	// before mutating any state so a stale rollback can never overwrite a newer update.
	for _, change := range transaction.changes {
		if *change.revision != change.expected+1 {
			transaction.unlockGroups()
			membershipTopologyMu.Unlock()
			transaction.access.Unlock()
			return ErrMembershipConflict
		}
	}
	for _, participant := range transaction.participants {
		if err := participant.PreflightRollbackLocked(true); err != nil {
			transaction.unlockGroups()
			membershipTopologyMu.Unlock()
			transaction.access.Unlock()
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		transaction.unlockGroups()
		membershipTopologyMu.Unlock()
		transaction.access.Unlock()
		return err
	}
	// Phase 2 (infallible restore): undo all participants and native changes atomically.
	for i := len(transaction.participants) - 1; i >= 0; i-- {
		transaction.participants[i].ApplyRollbackLocked()
	}
	for _, change := range transaction.changes {
		if selector := change.selector; selector != nil {
			selector.tags, selector.outbounds = change.oldTags, change.oldByTag
			selector.selected.Store(change.oldTCP)
		} else {
			change.urltest.outbounds = change.oldMembers
			change.urltest.selectedOutboundTCP.Store(change.oldTCP)
			change.urltest.selectedOutboundUDP.Store(change.oldUDP)
		}
		change.dependencies.Store(change.oldTags)
		*change.revision++
	}
	transaction.finished = true
	transaction.rolledBack = true
	notify := collectMembershipNotifiers(transaction.changes, transaction.participants)
	transaction.unlockGroups()
	membershipTopologyMu.Unlock()
	transaction.access.Unlock()
	notify()
	return nil
}

// CommitParticipantStandalone executes a single-participant commit under the
// global topology lock, unconditionally enforcing non-enrolled ownership, live
// cycle validation across concrete members and managers, and post-unlock
// reference refreshes.
func CommitParticipantStandalone(participant MembershipParticipant) error {
	if participant == nil {
		return ErrMembershipInvalid
	}
	membershipTopologyMu.Lock()
	if err := participant.PreflightStandaloneCommit(); err != nil {
		membershipTopologyMu.Unlock()
		return err
	}
	if hasDependencyCycleWithOverlay(nil, []MembershipParticipant{participant}, false) {
		membershipTopologyMu.Unlock()
		return ErrMembershipInvalid
	}
	participant.Lock()
	if err := participant.PreflightCommitLocked(false); err != nil {
		participant.Unlock()
		membershipTopologyMu.Unlock()
		return err
	}
	participant.ApplyCommitLocked()
	participant.Unlock()
	membershipTopologyMu.Unlock()
	participant.NotifyReferences()
	return nil
}

// RollbackParticipantStandalone executes a single-participant rollback under
// the global topology lock, unconditionally enforcing non-enrolled ownership
// and rejecting rollbacks that would restore an edge closing a live cycle.
func RollbackParticipantStandalone(participant MembershipParticipant) error {
	if participant == nil {
		return ErrMembershipInvalid
	}
	membershipTopologyMu.Lock()
	needsRollback, err := participant.PreflightStandaloneRollback()
	if err != nil || !needsRollback {
		membershipTopologyMu.Unlock()
		return err
	}
	if hasDependencyCycleWithOverlay(nil, []MembershipParticipant{participant}, true) {
		membershipTopologyMu.Unlock()
		return ErrMembershipInvalid
	}
	participant.Lock()
	if err := participant.PreflightRollbackLocked(false); err != nil {
		participant.Unlock()
		membershipTopologyMu.Unlock()
		return err
	}
	participant.ApplyRollbackLocked()
	participant.Unlock()
	membershipTopologyMu.Unlock()
	participant.NotifyReferences()
	return nil
}

func (transaction *MembershipTransaction) lock(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if transaction.access.TryLock() {
			return nil
		}
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func acquireMembershipDialer(outbound adapter.Outbound) (N.Dialer, func(), error) {
	if leased, ok := outbound.(adapter.OutboundWithDialerLease); ok {
		return leased.AcquireDialer()
	}
	return outbound, func() {}, nil
}

type membershipLeasedOutbound struct {
	adapter.Outbound
	dialer N.Dialer
}

func (outbound *membershipLeasedOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return outbound.dialer.DialContext(ctx, network, destination)
}

func (outbound *membershipLeasedOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return outbound.dialer.ListenPacket(ctx, destination)
}

func (outbound *membershipLeasedOutbound) MultiplexEnabled() bool {
	multiplex, ok := outbound.Outbound.(adapter.OutboundWithMultiplex)
	return ok && multiplex.MultiplexEnabled()
}

// Called while the membership lock is held. Nested groups remain native and
// acquire their own snapshot when tested; only lease-aware leaves are wrapped.
func leaseMembershipOutbounds(members []adapter.Outbound) ([]adapter.Outbound, func(), error) {
	var releases []func()
	release := func() {
		for _, done := range releases {
			done()
		}
	}
	leased := slices.Clone(members)
	for index, member := range leased {
		if _, group := member.(adapter.OutboundGroup); group {
			continue
		}
		if _, ok := member.(adapter.OutboundWithDialerLease); !ok {
			continue
		}
		dialer, done, err := acquireMembershipDialer(member)
		if err != nil {
			release()
			return nil, nil, err
		}
		releases = append(releases, done)
		leased[index] = &membershipLeasedOutbound{Outbound: member, dialer: dialer}
	}
	return leased, release, nil
}

func (transaction *MembershipTransaction) Release() {
	transaction.access.Lock()
	defer transaction.access.Unlock()
	if transaction.committed {
		transaction.finished = true
		transaction.changes = nil
		transaction.participants = nil
		transaction.lockables = nil
	}
}

// leaseSelectedMember is called with the owning group's membership lock held.
// Routing resolves a group to its member and dials that member directly; the
// lease keeps the selection valid for every dial attempt of the routed
// connection (serial address fallback included) even if a membership commit
// retires the member meanwhile. The router releases it when the connection
// closes; established flows stay counted by the member itself. Nested groups
// resolve their own members, and members without lease support are returned
// as is.
func leaseSelectedMember(member adapter.Outbound) (adapter.Outbound, func(), error) {
	noop := func() {}
	if member == nil {
		return nil, noop, nil
	}
	if _, nested := member.(adapter.OutboundGroup); nested {
		return member, noop, nil
	}
	leaser, ok := member.(adapter.OutboundWithDialerLease)
	if !ok {
		return member, noop, nil
	}
	dialer, release, err := leaser.AcquireDialer()
	if err != nil {
		return nil, noop, err
	}
	return &membershipLeasedOutbound{Outbound: member, dialer: dialer}, sync.OnceFunc(release), nil
}

type groupOverlay struct {
	groupObj adapter.Outbound
	members  []adapter.Outbound
	deps     []string
	resolve  func(string) (adapter.Outbound, bool)
}

// hasDependencyCycleWithOverlay validates the complete live dependency graph
// overlaid with either proposed (rollback=false) or restored (rollback=true)
// edges across all native updates and additive participants. Each updated group
// traverses its own concrete member instances directly (preventing same-tag
// shadowing across groups), resolves transitive dependencies through local and
// live OutboundManager resolvers, and fails closed if any non-empty transitive
// dependency cannot be resolved. Must be called without holding per-group locks
// and under membershipTopologyMu during enrollment/commit/rollback.
func hasDependencyCycleWithOverlay(changes []*membershipChange, participants []MembershipParticipant, rollback bool) bool {
	overlay := make(map[string]groupOverlay, len(changes)+len(participants))
	allResolvers := make([]func(string) (adapter.Outbound, bool), 0, len(changes)+len(participants))

	for _, change := range changes {
		var resolve func(string) (adapter.Outbound, bool)
		if change.outboundMgr != nil {
			resolve = change.outboundMgr.Outbound
			allResolvers = append(allResolvers, resolve)
		}
		if rollback {
			overlay[change.tag] = groupOverlay{
				groupObj: change.groupObj,
				members:  change.oldMembers,
				deps:     change.oldTags,
				resolve:  resolve,
			}
		} else {
			overlay[change.tag] = groupOverlay{
				groupObj: change.groupObj,
				members:  change.members,
				deps:     change.tags,
				resolve:  resolve,
			}
		}
	}
	for _, participant := range participants {
		resolve := participant.ResolveOutbound
		allResolvers = append(allResolvers, resolve)
		if rollback {
			overlay[participant.Tag()] = groupOverlay{
				groupObj: participant.Group(),
				members:  participant.RestoredMembers(),
				deps:     participant.RestoredDependencies(),
				resolve:  resolve,
			}
		} else {
			overlay[participant.Tag()] = groupOverlay{
				groupObj: participant.Group(),
				members:  participant.ProposedMembers(),
				deps:     participant.ProposedDependencies(),
				resolve:  resolve,
			}
		}
	}

	resolveExternal := func(tag string, preferred func(string) (adapter.Outbound, bool)) (adapter.Outbound, bool) {
		if preferred != nil {
			if out, ok := preferred(tag); ok && out != nil {
				return out, true
			}
		}
		for _, r := range allResolvers {
			if r == nil {
				continue
			}
			if out, ok := r(tag); ok && out != nil {
				return out, true
			}
		}
		return nil, false
	}

	const (
		colorUnvisited = 0
		colorVisiting  = 1
		colorVisited   = 2
	)

	// Walk independently from each root group in the overlay so distinct
	// concrete member objects or per-group resolvers can never pollute another
	// group's memoized traversal state.
	for rootTag := range overlay {
		color := make(map[string]uint8, len(overlay)*2)
		var visitTag func(tag string, preferred func(string) (adapter.Outbound, bool)) bool
		visitTag = func(tag string, preferred func(string) (adapter.Outbound, bool)) bool {
			if tag == "" {
				return false
			}
			switch color[tag] {
			case colorVisiting:
				return true
			case colorVisited:
				return false
			}
			color[tag] = colorVisiting
			if ov, isUpdated := overlay[tag]; isUpdated {
				covered := make(map[string]struct{}, len(ov.members))
				for _, member := range ov.members {
					if member == nil {
						return true
					}
					mTag := member.Tag()
					if mTag != "" {
						covered[mTag] = struct{}{}
						if ov2, memberIsUpdated := overlay[mTag]; memberIsUpdated && (ov2.groupObj == nil || ov2.groupObj == member) {
							if visitTag(mTag, ov.resolve) {
								return true
							}
							continue
						}
					}
					for _, dep := range member.Dependencies() {
						if dep == "" {
							continue
						}
						if mTag != "" && dep == mTag {
							return true
						}
						if visitTag(dep, ov.resolve) {
							return true
						}
					}
				}
				for _, dep := range ov.deps {
					if dep == "" {
						continue
					}
					if _, seen := covered[dep]; seen {
						continue
					}
					if visitTag(dep, ov.resolve) {
						return true
					}
				}
				color[tag] = colorVisited
				return false
			}
			out, ok := resolveExternal(tag, preferred)
			if !ok || out == nil {
				// Fail closed when a referenced transitive dependency cannot be
				// resolved: we cannot prove the resulting topology is acyclic.
				return true
			}
			for _, dep := range out.Dependencies() {
				if dep == "" {
					continue
				}
				if visitTag(dep, preferred) {
					return true
				}
			}
			color[tag] = colorVisited
			return false
		}
		if visitTag(rootTag, overlay[rootTag].resolve) {
			return true
		}
	}
	return false
}
