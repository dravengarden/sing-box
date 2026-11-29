package group

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeParticipant struct {
	tag       string
	mu        sync.RWMutex
	val       int
	prev      int
	committed bool
	rolled    bool
	failNext  bool
}

func (p *fakeParticipant) Tag() string   { return p.tag }
func (p *fakeParticipant) TryLock() bool { return p.mu.TryLock() }
func (p *fakeParticipant) Unlock()       { p.mu.Unlock() }

func (p *fakeParticipant) CommitLocked() error {
	if p.failNext {
		return errors.New("injected commit failure")
	}
	p.prev = p.val
	p.val = 2
	p.committed = true
	return nil
}

func (p *fakeParticipant) RollbackLocked() error {
	if !p.committed || p.rolled {
		return nil
	}
	p.val = p.prev
	p.rolled = true
	return nil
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

func TestMembershipTransactionParticipantCommitFailureUndoesPrior(t *testing.T) {
	a := &fakeParticipant{tag: "group-a", val: 1}
	b := &fakeParticipant{tag: "group-b", val: 1, failNext: true}

	tx, err := PrepareMembershipWithParticipants(nil, []MembershipParticipant{a, b})
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if err := tx.Commit(context.Background()); err == nil {
		t.Fatal("expected commit failure")
	}
	if a.val != 1 || b.val != 1 {
		t.Fatalf("partial commit was not undone: a=%d b=%d", a.val, b.val)
	}
}
