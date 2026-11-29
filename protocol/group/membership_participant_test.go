package group

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"
)

type fakeParticipant struct {
	tag              string
	mu               sync.RWMutex
	val              int
	prev             int
	revision         uint64
	expectedRev      uint64
	deps             []string
	members          []adapter.Outbound
	prevDeps         []string
	prevMembers      []adapter.Outbound
	resolveFn        func(tag string) (adapter.Outbound, bool)
	enrolled         bool
	committed        bool
	rolled           bool
	failCommitPref   bool
	failRollbackPref bool
	notifyCount      atomic.Int32
	onNotify         func()
}

func (p *fakeParticipant) Tag() string             { return p.tag }
func (p *fakeParticipant) Group() adapter.Outbound { return nil }
func (p *fakeParticipant) Lock()                   { p.mu.Lock() }
func (p *fakeParticipant) TryLock() bool           { return p.mu.TryLock() }
func (p *fakeParticipant) Unlock()                 { p.mu.Unlock() }

func (p *fakeParticipant) Enroll() bool {
	if p.enrolled || p.committed || p.rolled {
		return false
	}
	p.enrolled = true
	return true
}

func (p *fakeParticipant) Unenroll() {
	if !p.committed && !p.rolled {
		p.enrolled = false
	}
}

func (p *fakeParticipant) ProposedDependencies() []string {
	return slices.Clone(p.deps)
}

func (p *fakeParticipant) ProposedMembers() []adapter.Outbound {
	return slices.Clone(p.members)
}

func (p *fakeParticipant) RestoredDependencies() []string {
	return slices.Clone(p.prevDeps)
}

func (p *fakeParticipant) RestoredMembers() []adapter.Outbound {
	return slices.Clone(p.prevMembers)
}

func (p *fakeParticipant) ResolveOutbound(tag string) (adapter.Outbound, bool) {
	if p.resolveFn == nil {
		return nil, false
	}
	return p.resolveFn(tag)
}

func (p *fakeParticipant) PreflightStandaloneCommit() error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.enrolled {
		return ErrMembershipInvalid
	}
	if p.committed || p.rolled {
		return ErrMembershipFinished
	}
	return nil
}

func (p *fakeParticipant) PreflightStandaloneRollback() (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.enrolled {
		return false, ErrMembershipInvalid
	}
	if p.rolled {
		return false, nil
	}
	if !p.committed {
		p.rolled = true
		return false, nil
	}
	return true, nil
}

func (p *fakeParticipant) PreflightCommitLocked(enrolled bool) error {
	if p.enrolled != enrolled {
		return ErrMembershipInvalid
	}
	if p.failCommitPref {
		return errors.New("injected commit preflight failure")
	}
	if p.committed || p.rolled {
		return ErrMembershipFinished
	}
	if p.revision != p.expectedRev {
		return ErrMembershipConflict
	}
	return nil
}

func (p *fakeParticipant) ApplyCommitLocked() {
	p.prev = p.val
	p.val = 2
	p.revision++
	p.committed = true
}

func (p *fakeParticipant) PreflightRollbackLocked(enrolled bool) error {
	if p.enrolled != enrolled {
		return ErrMembershipInvalid
	}
	if p.failRollbackPref {
		return errors.New("injected rollback preflight failure")
	}
	if !p.committed || p.rolled {
		return ErrMembershipFinished
	}
	if p.revision != p.expectedRev+1 {
		return ErrMembershipConflict
	}
	return nil
}

func (p *fakeParticipant) ApplyRollbackLocked() {
	if !p.committed || p.rolled {
		return
	}
	p.val = p.prev
	p.revision++
	p.rolled = true
}

func (p *fakeParticipant) NotifyReferences() {
	p.notifyCount.Add(1)
	if p.onNotify != nil {
		p.onNotify()
	}
}

func TestMembershipTransactionParticipantsAtomicCommitAndRollback(t *testing.T) {
	a := &fakeParticipant{tag: "group-a", val: 1}
	b := &fakeParticipant{tag: "group-b", val: 1}
	// Verify NotifyReferences runs with all locks released (re-locking must not deadlock).
	a.onNotify = func() {
		a.mu.RLock()
		a.mu.RUnlock()
	}

	tx, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{b, a})
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	// Enrolled participant cannot be enrolled a second time.
	if _, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{a}); !errors.Is(err, ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for double enrollment, got %v", err)
	}

	// Canceled context must not mutate any participant.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tx.Commit(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if a.val != 1 || b.val != 1 {
		t.Fatalf("canceled commit mutated state: a=%d b=%d", a.val, b.val)
	}

	// Contended lock must respect deadline without mutating anything.
	b.mu.Lock()
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	err = tx.Commit(shortCtx)
	shortCancel()
	b.mu.Unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded on contended lock, got %v", err)
	}
	if a.val != 1 || b.val != 1 {
		t.Fatalf("timed out commit mutated state: a=%d b=%d", a.val, b.val)
	}

	// Concurrent readers locking both in tag order must never observe a torn generation.
	var stop atomic.Bool
	var torn atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				a.mu.RLock()
				b.mu.RLock()
				if a.val != b.val {
					torn.Store(true)
				}
				b.mu.RUnlock()
				a.mu.RUnlock()
			}
		}()
	}

	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if a.val != 2 || b.val != 2 {
		t.Fatalf("expected committed state 2/2, got %d/%d", a.val, b.val)
	}
	if a.notifyCount.Load() != 1 || b.notifyCount.Load() != 1 {
		t.Fatalf("expected 1 reference notification on commit, got a=%d b=%d", a.notifyCount.Load(), b.notifyCount.Load())
	}

	// Rollback on contended lock fails without marking transaction finished, so retry succeeds.
	a.mu.Lock()
	rbCtx, rbCancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	err = tx.Rollback(rbCtx)
	rbCancel()
	a.mu.Unlock()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected rollback timeout, got %v", err)
	}
	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatalf("retry rollback: %v", err)
	}
	stop.Store(true)
	wg.Wait()
	if torn.Load() {
		t.Fatal("concurrent reader observed torn generation across participants")
	}
	if a.val != 1 || b.val != 1 {
		t.Fatalf("expected rolled back state 1/1, got %d/%d", a.val, b.val)
	}
	if a.notifyCount.Load() != 2 || b.notifyCount.Load() != 2 {
		t.Fatalf("expected 2 reference notifications after rollback, got a=%d b=%d", a.notifyCount.Load(), b.notifyCount.Load())
	}
}

func TestMembershipTransactionParticipantPreflightFailureLeavesAllUntouched(t *testing.T) {
	selector, _, members := membershipTestGroups(t)
	a := &fakeParticipant{tag: "group-a", val: 1}
	b := &fakeParticipant{tag: "group-b", val: 1, failCommitPref: true}

	tx, err := PrepareMembershipWithParticipants(
		[]MembershipUpdate{{Group: selector, Members: []adapter.Outbound{members[0], members[2]}}},
		[]MembershipParticipant{a, b},
	)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if err := tx.Commit(context.Background()); err == nil {
		t.Fatal("expected commit preflight failure")
	}
	if a.val != 1 || b.val != 1 || !slices.Equal(selector.All(), []string{"a", "b"}) {
		t.Fatalf("failed preflight mutated state: a=%d b=%d selector=%v", a.val, b.val, selector.All())
	}
}

func TestMembershipTransactionStaleParticipantRollbackFailsAtomically(t *testing.T) {
	selector, _, members := membershipTestGroups(t)
	a := &fakeParticipant{tag: "group-a", val: 1}

	tx, err := PrepareMembershipWithParticipants(
		[]MembershipUpdate{{Group: selector, Members: []adapter.Outbound{members[0], members[2]}}},
		[]MembershipParticipant{a},
	)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("commit: %v", err)
	}
	// Simulate a newer additive update advancing participant revision.
	a.mu.Lock()
	a.revision++
	a.val = 99
	a.mu.Unlock()

	if err := tx.Rollback(context.Background()); !errors.Is(err, ErrMembershipConflict) {
		t.Fatalf("expected ErrMembershipConflict on stale rollback, got %v", err)
	}
	// Neither native selector nor participant should have been partially rolled back.
	if a.val != 99 || !slices.Equal(selector.All(), []string{"a", "c"}) {
		t.Fatalf("stale rollback partially mutated state: a=%d selector=%v", a.val, selector.All())
	}
}

func TestMembershipTransactionRejectsProposedAndRollbackDependencyCycles(t *testing.T) {
	// Mutual 2-participant cycle. Also verifies Unenroll runs on prepare failure.
	a := &fakeParticipant{tag: "ab-a", deps: []string{"ab-b"}}
	b := &fakeParticipant{tag: "ab-b", deps: []string{"ab-a"}}
	if _, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{a, b}); !errors.Is(err, ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for mutual cycle, got %v", err)
	}
	if a.enrolled || b.enrolled {
		t.Fatal("failed prepare left participants enrolled")
	}

	// Self cycle.
	self := &fakeParticipant{tag: "ab-self", deps: []string{"ab-self"}}
	if _, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{self}); !errors.Is(err, ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for self cycle, got %v", err)
	}

	// Indirect cycle through an unchanged external outbound.
	extLeaf := newMembershipTestLeaf("leaf-x")
	ext := &depStubOutbound{Outbound: extLeaf, tag: "ext-group", deps: []string{"ab-1"}}
	p := &fakeParticipant{
		tag:  "ab-1",
		deps: []string{"ext-group"},
		resolveFn: func(tag string) (adapter.Outbound, bool) {
			if tag == "ext-group" {
				return ext, true
			}
			return nil, false
		},
	}
	if _, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{p}); !errors.Is(err, ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for indirect external cycle, got %v", err)
	}

	// Rollback that restores an edge closing a live cycle must fail with ErrMembershipInvalid.
	liveBDeps := []string{"leaf-x"}
	liveB := &dynamicDepStubOutbound{Outbound: extLeaf, tag: "grp-b", depsFn: func() []string { return liveBDeps }}
	rbA := &fakeParticipant{
		tag:         "grp-a",
		val:         1,
		deps:        []string{"leaf-x"},
		members:     []adapter.Outbound{extLeaf},
		prevDeps:    []string{"grp-b"},
		prevMembers: []adapter.Outbound{liveB},
		resolveFn: func(tag string) (adapter.Outbound, bool) {
			switch tag {
			case "grp-b":
				return liveB, true
			case "leaf-x":
				return extLeaf, true
			default:
				return nil, false
			}
		},
	}
	txRB, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{rbA})
	if err != nil {
		t.Fatalf("prepare rollback-cycle tx: %v", err)
	}
	if err := txRB.Commit(context.Background()); err != nil {
		t.Fatalf("commit rollback-cycle tx: %v", err)
	}
	// Now liveB points back to grp-a; rolling back rbA would restore grp-a -> grp-b -> grp-a.
	liveBDeps = []string{"grp-a"}
	if err := txRB.Rollback(context.Background()); !errors.Is(err, ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for cyclic rollback, got %v", err)
	}
	if rbA.val != 2 {
		t.Fatalf("rejected cyclic rollback mutated state: val=%d", rbA.val)
	}
}

func TestNativeMembershipRejectsLeafDetourCyclesAndNotifiesHistory(t *testing.T) {
	leafA := newMembershipTestLeaf("a")
	leafB := newMembershipTestLeaf("b")
	directDetour := &depStubOutbound{Outbound: newMembershipTestLeaf("detour-direct"), tag: "detour-direct", deps: []string{"sel-detour"}}
	hopOut := &depStubOutbound{Outbound: newMembershipTestLeaf("hop-mid"), tag: "hop-mid", deps: []string{"sel-detour"}}
	indirectDetour := &depStubOutbound{Outbound: newMembershipTestLeaf("detour-indirect"), tag: "detour-indirect", deps: []string{"hop-mid"}}

	manager := &membershipTestManager{members: map[string]adapter.Outbound{
		"a":               leafA,
		"b":               leafB,
		"detour-direct":   directDetour,
		"hop-mid":         hopOut,
		"detour-indirect": indirectDetour,
	}}
	history := urltest.NewHistoryStorage()
	var notifyHits atomic.Int32
	sub := observable.NewSubscriber[struct{}](16)
	history.AddUpdateHook(sub)
	defer func() {
		_ = sub.Close()
		_ = history.Close()
	}()
	ch, done := sub.Subscription()
	go func() {
		for {
			select {
			case <-ch:
				notifyHits.Add(1)
			case <-done:
				return
			}
		}
	}()

	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), manager)
	ctx = service.ContextWithPtr(ctx, history)
	rawSel, err := NewSelector(ctx, nil, log.NewNOPFactory().Logger(), "sel-detour", option.SelectorOutboundOptions{
		Outbounds: []string{"a", "b"},
		Default:   "a",
	})
	if err != nil {
		t.Fatalf("NewSelector: %v", err)
	}
	sel := rawSel.(*Selector)
	if err := sel.Start(adapter.StartStateStart, adapter.NewScope(ctx, log.NewNOPFactory().Logger())); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Direct leaf detour back to Selector must be rejected.
	if _, err := PrepareMembership([]MembershipUpdate{{Group: sel, Members: []adapter.Outbound{leafA, directDetour}}}); !errors.Is(err, ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for direct detour cycle, got %v", err)
	}
	// Indirect leaf detour via OutboundManager hop back to Selector must be rejected.
	if _, err := PrepareMembership([]MembershipUpdate{{Group: sel, Members: []adapter.Outbound{leafA, indirectDetour}}}); !errors.Is(err, ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for indirect detour cycle, got %v", err)
	}

	// Valid native membership commit & rollback trigger history notifications.
	leafC := newMembershipTestLeaf("c")
	manager.members["c"] = leafC
	tx, err := PrepareMembership([]MembershipUpdate{{Group: sel, Members: []adapter.Outbound{leafA, leafC}}})
	if err != nil {
		t.Fatalf("PrepareMembership valid: %v", err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for notifyHits.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if notifyHits.Load() < 2 {
		t.Fatalf("expected >=2 history notifications for commit+rollback, got %d", notifyHits.Load())
	}
}

type depStubOutbound struct {
	adapter.Outbound
	tag  string
	deps []string
}

func (d *depStubOutbound) Tag() string            { return d.tag }
func (d *depStubOutbound) Dependencies() []string { return d.deps }

type dynamicDepStubOutbound struct {
	adapter.Outbound
	tag    string
	depsFn func() []string
}

func (d *dynamicDepStubOutbound) Tag() string            { return d.tag }
func (d *dynamicDepStubOutbound) Dependencies() []string { return d.depsFn() }

func TestMembershipRound3SameTagShadowingUnresolvableDepEnrollmentRaceAndUncommittedAbort(t *testing.T) {
	// 1. Finding #1: Two groups supplying different concrete leaf instances with the
	// SAME tag ("shared-leaf") where one detours back to its owning group must NEVER
	// let the harmless instance hide the cyclic instance.
	leafHarmless := newMembershipTestLeaf("shared-leaf")
	leafCyclic := &depStubOutbound{Outbound: newMembershipTestLeaf("shared-leaf"), tag: "shared-leaf", deps: []string{"grp-1"}}
	p1 := &fakeParticipant{tag: "grp-1", deps: []string{"shared-leaf"}, members: []adapter.Outbound{leafCyclic}}
	p2 := &fakeParticipant{tag: "grp-2", deps: []string{"shared-leaf"}, members: []adapter.Outbound{leafHarmless}}
	for range 20 {
		if _, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{p1, p2}); !errors.Is(err, ErrMembershipInvalid) {
			t.Fatalf("expected ErrMembershipInvalid when same-tag member detours back to grp-1, got %v", err)
		}
		if _, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{p2, p1}); !errors.Is(err, ErrMembershipInvalid) {
			t.Fatalf("expected ErrMembershipInvalid in reverse order, got %v", err)
		}
	}

	// 2. Finding #2: Unresolvable transitive dependency fails closed with ErrMembershipInvalid.
	danglingLeaf := &depStubOutbound{Outbound: newMembershipTestLeaf("dangling"), tag: "dangling", deps: []string{"missing-hop"}}
	pDangling := &fakeParticipant{tag: "grp-dangling", deps: []string{"dangling"}, members: []adapter.Outbound{danglingLeaf}}
	if _, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{pDangling}); !errors.Is(err, ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for unresolvable transitive dependency, got %v", err)
	}

	// 3. Finding #3: Enrollment and standalone commit are serialized by membershipTopologyMu
	// so both can NEVER succeed concurrently on the same participant.
	for iter := 0; iter < 50; iter++ {
		part := &fakeParticipant{tag: "grp-race", val: 1}
		start := make(chan struct{})
		var (
			mixTx   *MembershipTransaction
			mixErr  error
			soloErr error
			wg      sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			mixTx, mixErr = PrepareMembershipWithParticipants(nil, []MembershipParticipant{part})
		}()
		go func() {
			defer wg.Done()
			<-start
			soloErr = CommitParticipantStandalone(part)
		}()
		close(start)
		wg.Wait()
		if mixErr == nil && soloErr == nil {
			t.Fatalf("iter %d: BOTH mixed enrollment and standalone commit succeeded!", iter)
		}
		if mixTx != nil {
			_ = mixTx.Rollback(context.Background())
		}
	}

	// 4. Finding #11: Aborting an uncommitted mixed transaction via Rollback releases
	// ownership of its participants so they can be committed standalone or re-enrolled.
	reusable := &fakeParticipant{tag: "grp-reuse", val: 1}
	txUncommitted, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{reusable})
	if err != nil {
		t.Fatalf("PrepareMembershipWithParticipants: %v", err)
	}
	if err := txUncommitted.Rollback(context.Background()); err != nil {
		t.Fatalf("pre-commit Rollback: %v", err)
	}
	if reusable.enrolled {
		t.Fatal("pre-commit Rollback left participant enrolled")
	}
	if err := CommitParticipantStandalone(reusable); err != nil {
		t.Fatalf("expected reusable participant to commit standalone after pre-commit abort, got %v", err)
	}
}
