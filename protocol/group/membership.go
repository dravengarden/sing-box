package group

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var (
	ErrMembershipInvalid  = errors.New("invalid flat group membership update")
	ErrMembershipConflict = errors.New("group membership changed since preparation")
	ErrMembershipFinished = errors.New("group membership transaction is finished")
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
	selector     *Selector
	urltest      *URLTestGroup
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

// MembershipTransaction acquires every affected group before publishing any
// state. Failed preparation/lock acquisition changes nothing. A successful
// commit keeps previous references available for rollback until Release.
// Use a bounded context. Network operations never hold membership locks;
// OutboundWithDialerLease lets the caller pin a selected leaf before unlocking.
// MembershipParticipant lets additive outbound groups (such as tier_sticky and
// ab_test) join a MembershipTransaction so all native and additive groups
// acquire locks together in deterministic tag order, validate revisions and
// preflight invariants before mutating anything, and publish or roll back
// atomically under one data-plane barrier.
type MembershipParticipant interface {
	Tag() string
	TryLock() bool
	Unlock()
	ProposedDependencies() []string
	ResolveOutbound(tag string) (adapter.Outbound, bool)
	PreflightCommitLocked() error
	ApplyCommitLocked()
	PreflightRollbackLocked() error
	ApplyRollbackLocked()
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
		change := &membershipChange{tag: update.Group.Tag(), members: slices.Clone(update.Members), byTag: make(map[string]adapter.Outbound), fallback: update.Fallback, fallbackTCP: update.FallbackTCP, fallbackUDP: update.FallbackUDP}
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
			change.selector, change.access, change.revision = group, &group.membershipAccess, &group.membershipRevision
			change.dependencies = &group.dependencyTags
		case *URLTest:
			if group.group == nil || update.Fallback != "" {
				return nil, ErrMembershipInvalid
			}
			change.urltest, change.access, change.revision = group.group, &group.group.updateAccess, &group.group.membershipRevision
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
	if hasProposedDependencyCycle(transaction.changes, transaction.participants) {
		return nil, ErrMembershipInvalid
	}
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

func (transaction *MembershipTransaction) Commit(ctx context.Context) error {
	if err := transaction.lock(ctx); err != nil {
		return err
	}
	defer transaction.access.Unlock()
	if transaction.finished {
		return ErrMembershipFinished
	}
	if transaction.committed {
		return nil
	}
	if err := transaction.lockGroups(ctx); err != nil {
		return err
	}
	defer transaction.unlockGroups()
	// Phase 1 (preflight): verify every native and additive revision/invariant
	// while all locks are held before mutating any state.
	for _, change := range transaction.changes {
		if *change.revision != change.expected {
			return ErrMembershipConflict
		}
	}
	for _, participant := range transaction.participants {
		if err := participant.PreflightCommitLocked(); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Phase 2 (infallible apply): all checks passed under the global lock barrier.
	for _, change := range transaction.changes {
		change.oldTags = change.dependencies.Load()
		if selector := change.selector; selector != nil {
			change.oldTags, change.oldByTag, change.oldTCP = selector.tags, selector.outbounds, selector.selected.Load()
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
	defer transaction.access.Unlock()
	if transaction.rolledBack {
		return nil
	}
	if transaction.finished {
		return ErrMembershipFinished
	}
	if !transaction.committed {
		transaction.finished = true
		transaction.rolledBack = true
		return nil
	}
	if err := transaction.lockGroups(ctx); err != nil {
		return err
	}
	defer transaction.unlockGroups()
	// Phase 1 (preflight): verify every native AND additive revision before
	// mutating any state so a stale rollback can never overwrite a newer update.
	for _, change := range transaction.changes {
		if *change.revision != change.expected+1 {
			return ErrMembershipConflict
		}
	}
	for _, participant := range transaction.participants {
		if err := participant.PreflightRollbackLocked(); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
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

// hasProposedDependencyCycle validates the combined proposed dependency graph
// across all native updates, additive participants, and external outbounds
// reachable through participant resolvers so hot updates can never introduce
// direct or indirect routing cycles.
func hasProposedDependencyCycle(changes []*membershipChange, participants []MembershipParticipant) bool {
	proposed := make(map[string][]string, len(changes)+len(participants))
	for _, change := range changes {
		proposed[change.tag] = change.tags
	}
	var resolvers []func(string) (adapter.Outbound, bool)
	for _, participant := range participants {
		proposed[participant.Tag()] = participant.ProposedDependencies()
		resolvers = append(resolvers, participant.ResolveOutbound)
	}
	depsOf := func(tag string) []string {
		if deps, ok := proposed[tag]; ok {
			return deps
		}
		for _, resolve := range resolvers {
			if out, ok := resolve(tag); ok && out != nil {
				return out.Dependencies()
			}
		}
		return nil
	}
	const (
		colorUnvisited = 0
		colorVisiting  = 1
		colorVisited   = 2
	)
	color := make(map[string]uint8, len(proposed)*2)
	var visit func(tag string) bool
	visit = func(tag string) bool {
		switch color[tag] {
		case colorVisiting:
			return true
		case colorVisited:
			return false
		}
		color[tag] = colorVisiting
		for _, dep := range depsOf(tag) {
			if dep == "" {
				continue
			}
			if visit(dep) {
				return true
			}
		}
		color[tag] = colorVisited
		return false
	}
	for tag := range proposed {
		if visit(tag) {
			return true
		}
	}
	return false
}
