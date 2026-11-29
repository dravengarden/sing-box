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
)

type fakeParticipant struct {
	tag              string
	mu               sync.RWMutex
	val              int
	prev             int
	revision         uint64
	expectedRev      uint64
	deps             []string
	resolveFn        func(tag string) (adapter.Outbound, bool)
	committed        bool
	rolled           bool
	failCommitPref   bool
	failRollbackPref bool
}

func (p *fakeParticipant) Tag() string   { return p.tag }
func (p *fakeParticipant) TryLock() bool { return p.mu.TryLock() }
func (p *fakeParticipant) Unlock()       { p.mu.Unlock() }

func (p *fakeParticipant) ProposedDependencies() []string {
	return slices.Clone(p.deps)
}

func (p *fakeParticipant) ResolveOutbound(tag string) (adapter.Outbound, bool) {
	if p.resolveFn == nil {
		return nil, false
	}
	return p.resolveFn(tag)
}

func (p *fakeParticipant) PreflightCommitLocked() error {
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

func (p *fakeParticipant) PreflightRollbackLocked() error {
	if p.failRollbackPref {
		return errors.New("injected rollback preflight failure")
	}
	if !p.committed || p.rolled {
		return nil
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

func TestMembershipTransactionParticipantsAtomicCommitAndRollback(t *testing.T) {
	a := &fakeParticipant{tag: "group-a", val: 1}
	b := &fakeParticipant{tag: "group-b", val: 1}

	tx, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{b, a})
	if err != nil {
		t.Fatalf("prepare: %v", err)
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

func TestMembershipTransactionRejectsProposedDependencyCycles(t *testing.T) {
	// Mutual 2-participant cycle.
	a := &fakeParticipant{tag: "ab-a", deps: []string{"ab-b"}}
	b := &fakeParticipant{tag: "ab-b", deps: []string{"ab-a"}}
	if _, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{a, b}); !errors.Is(err, ErrMembershipInvalid) {
		t.Fatalf("expected ErrMembershipInvalid for mutual cycle, got %v", err)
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
}

type depStubOutbound struct {
	adapter.Outbound
	tag  string
	deps []string
}

func (d *depStubOutbound) Tag() string            { return d.tag }
func (d *depStubOutbound) Dependencies() []string { return d.deps }
