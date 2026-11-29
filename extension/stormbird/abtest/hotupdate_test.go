package abtest

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func TestABTestHotUpdateWeightsCommitRollbackAndRace(t *testing.T) {
	outs := map[string]adapter.Outbound{
		"ctrl":  &stubOut{tag: "ctrl"},
		"treat": &stubOut{tag: "treat"},
		"cand":  &stubOut{tag: "cand"},
	}
	mgr := &stubMgr{m: outs}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)

	initial := Options{
		ExperimentID: "exp-ramp",
		ControlArm:   "control",
		BaselineArm:  "treatment",
		BucketBy:     "destination",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "ctrl", Weight: 0},
			{Name: "treatment", Outbound: "treat", Weight: 95},
			{Name: "candidate", Outbound: "cand", Weight: 5},
		},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "proxy", initial)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	resolve := func(tag string) (adapter.Outbound, bool) {
		o, ok := outs[tag]
		return o, ok
	}

	// Telemetry dir change must be rejected fail-closed.
	badOpts := initial
	badOpts.Telemetry.Dir = "other-dir"
	if _, err := g.PrepareUpdate(badOpts, resolve); !errors.Is(err, ErrHotUpdateIneligible) {
		t.Fatalf("expected ErrHotUpdateIneligible for telemetry dir change, got %v", err)
	}

	// Concurrent dials while hot-updating weights 95/5 -> 50/50 -> rollback -> 0/100.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					md := adapter.InboundContext{Domain: "example.com"}
					out, rel, err := g.SelectForRoute(N.NetworkTCP, md)
					if err == nil && out != nil {
						c, derr := out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
						if derr == nil {
							_ = c.Close()
						}
					}
					if rel != nil {
						rel()
					}
					_ = g.Snapshot()
				}
			}
		}()
	}

	step50 := initial
	step50.Arms = []ArmOptions{
		{Name: "control", Outbound: "ctrl", Weight: 0},
		{Name: "treatment", Outbound: "treat", Weight: 50},
		{Name: "candidate", Outbound: "cand", Weight: 50},
	}
	tx, err := g.PrepareUpdate(step50, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate step50: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("Commit step50: %v", err)
	}
	snap := g.Snapshot()
	if snap.Arms[1].Weight != 50 || snap.Arms[2].Weight != 50 {
		t.Fatalf("unexpected weights after commit: %+v", snap.Arms)
	}

	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback step50: %v", err)
	}
	snap = g.Snapshot()
	if snap.Arms[1].Weight != 95 || snap.Arms[2].Weight != 5 {
		t.Fatalf("unexpected weights after rollback: %+v", snap.Arms)
	}

	step100 := initial
	step100.ExperimentID = "exp-promoted"
	step100.Arms = []ArmOptions{
		{Name: "control", Outbound: "ctrl", Weight: 0},
		{Name: "treatment", Outbound: "treat", Weight: 0},
		{Name: "candidate", Outbound: "cand", Weight: 100},
	}
	tx2, err := g.PrepareUpdate(step100, resolve)
	if err != nil {
		t.Fatalf("PrepareUpdate step100: %v", err)
	}
	if err := tx2.Commit(); err != nil {
		t.Fatalf("Commit step100: %v", err)
	}
	close(stop)
	wg.Wait()

	snap = g.Snapshot()
	if snap.ExperimentID != "exp-promoted" || snap.Arms[2].Weight != 100 {
		t.Fatalf("unexpected final snapshot: %+v", snap)
	}
}

func TestABTestHotUpdateParticipantWindowResetAndRollback(t *testing.T) {
	outs := map[string]adapter.Outbound{
		"ctrl-out": &stubOut{tag: "ctrl-out"},
		"tr-out":   &stubOut{tag: "tr-out"},
	}
	mgr := &stubMgr{m: outs}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)

	guardOn := true
	initial := Options{
		ExperimentID: "exp-win",
		ControlArm:   "control",
		BaselineArm:  "control",
		BucketBy:     "destination",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "ctrl-out", Weight: 100},
			{Name: "treatment", Outbound: "tr-out", Weight: 0},
		},
		Guardrail: GuardrailOptions{Enabled: &guardOn, MinFlows: 10, MaxErrorRate: 0.15},
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "proxy-ab", initial)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer g.Close()

	g.mu.Lock()
	g.arms[0].flowsOK, g.arms[0].winOK = 50, 20
	g.arms[1].flowsOK, g.arms[1].flowsErr, g.arms[1].winOK, g.arms[1].winErr = 5, 5, 5, 5
	g.mu.Unlock()

	resolve := func(tag string) (adapter.Outbound, bool) {
		o, ok := outs[tag]
		return o, ok
	}

	nextOpts := initial
	nextOpts.Arms = []ArmOptions{
		{Name: "control", Outbound: "ctrl-out", Weight: 50},
		{Name: "treatment", Outbound: "tr-out", Weight: 50},
	}
	abTx, err := g.PrepareUpdate(nextOpts, resolve)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	var _ group.MembershipParticipant = abTx

	mtx, err := group.PrepareMembershipWithParticipants(nil, []group.MembershipParticipant{abTx})
	if err != nil {
		t.Fatalf("PrepareMembershipWithParticipants: %v", err)
	}
	if err := mtx.Commit(context.Background()); err != nil {
		t.Fatalf("commit: %v", err)
	}
	snap := g.Snapshot()
	for _, arm := range snap.Arms {
		if arm.Name == "treatment" {
			if arm.FlowsOK != 5 || arm.FlowsErr != 5 {
				t.Fatalf("expected lifetime flows preserved (5/5), got %d/%d", arm.FlowsOK, arm.FlowsErr)
			}
			if arm.WinOK != 0 || arm.WinErr != 0 {
				t.Fatalf("expected rolling window reset on weight change, got %d/%d", arm.WinOK, arm.WinErr)
			}
		}
	}
	if err := mtx.Rollback(context.Background()); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	snap = g.Snapshot()
	for _, arm := range snap.Arms {
		if arm.Name == "treatment" && (arm.WinOK != 5 || arm.WinErr != 5) {
			t.Fatalf("expected rolling window restored on rollback (5/5), got %d/%d", arm.WinOK, arm.WinErr)
		}
	}
}
