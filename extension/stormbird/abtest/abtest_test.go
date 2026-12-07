package abtest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/extension/stormbird/tcpinfo"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

type stubOut struct {
	tag     string
	failErr atomic.Pointer[error]
}

func (s *stubOut) Type() string           { return "stub" }
func (s *stubOut) Tag() string            { return s.tag }
func (s *stubOut) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (s *stubOut) Dependencies() []string { return nil }
func (s *stubOut) DialContext(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	if v := s.failErr.Load(); v != nil {
		return nil, *v
	}
	c1, c2 := net.Pipe()
	go func() { _ = c2.Close() }()
	return c1, nil
}
func (s *stubOut) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unused")
}

type stubMgr struct {
	m map[string]adapter.Outbound
}

func (m *stubMgr) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (m *stubMgr) Outbounds() []adapter.Outbound {
	out := make([]adapter.Outbound, 0, len(m.m))
	for _, v := range m.m {
		out = append(out, v)
	}
	return out
}
func (m *stubMgr) Outbound(tag string) (adapter.Outbound, bool) { o, ok := m.m[tag]; return o, ok }
func (m *stubMgr) Default() adapter.Outbound                    { return nil }
func (m *stubMgr) Create(context.Context, adapter.Router, log.ContextLogger, string, string, any) error {
	return nil
}
func (m *stubMgr) Remove(string) error { return nil }

func TestABTestMultiArmSplitAutoRollbackAndClioTelemetry(t *testing.T) {
	dir := t.TempDir()
	ctrl := &stubOut{tag: "cfg-control"}
	treatA := &stubOut{tag: "cfg-smux"}
	treatB := &stubOut{tag: "cfg-h2mux"}

	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), &stubMgr{
		m: map[string]adapter.Outbound{
			"cfg-control": ctrl,
			"cfg-smux":    treatA,
			"cfg-h2mux":   treatB,
		},
	})
	raw, err := New(ctx, nil, log.NewNOPFactory().NewLogger("ab"), "ab-main", Options{
		ExperimentID: "mux-2026-11",
		ControlArm:   "control",
		BucketBy:     "destination",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "cfg-control", Weight: 50},
			{Name: "smux", Outbound: "cfg-smux", Weight: 25},
			{Name: "h2mux", Outbound: "cfg-h2mux", Weight: 25},
		},
		Guardrail: GuardrailOptions{
			MinFlows:        10,
			MaxErrorRate:    0.30,
			RollbackCooloff: badoption.Duration(10 * time.Minute),
		},
		Telemetry: TelemetryOptions{
			Dir:            dir,
			Retain:         badoption.Duration(time.Hour),
			RotateInterval: badoption.Duration(10 * time.Minute),
			SegmentBytes:   65536,
			MaxBytes:       262144,
			RollupInterval: badoption.Duration(time.Hour),
			SampleRate:     1.0,
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	scope := adapter.NewScope(ctx, log.NewNOPFactory().NewLogger("ab"))
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := g.Start(adapter.StartStateStarted, scope); err != nil {
		t.Fatalf("Started: %v", err)
	}

	// All 3 active arms must be kept in References() so warm mux sessions stay alive.
	refs, _ := g.References()
	for _, want := range []string{"cfg-control", "cfg-smux", "cfg-h2mux"} {
		if !slices.Contains(refs, want) {
			t.Fatalf("expected %s in References(), got %v", want, refs)
		}
	}

	// Verify deterministic destination bucketing splits traffic across all 3 arms.
	counts := map[string]int{}
	for i := 0; i < 60; i++ {
		host := fmt.Sprintf("host-%d.example.com", i)
		m, rel, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: host})
		if err != nil {
			t.Fatalf("SelectForRoute: %v", err)
		}
		counts[m.Tag()]++
		c, dErr := m.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(host+":443"))
		if dErr == nil {
			_ = c.Close()
		}
		rel()
	}
	if counts["cfg-control"] == 0 || counts["cfg-smux"] == 0 || counts["cfg-h2mux"] == 0 {
		t.Fatalf("expected traffic across all 3 arms, got %v", counts)
	}

	// Inject persistent failure on treatA ("smux") and confirm guardrail auto-rolls it back!
	failErr := errors.New("simulated smux regression")
	treatA.failErr.Store(&failErr)
	for i := 0; i < 120; i++ {
		host := fmt.Sprintf("fail-%d.example.com", i)
		m, rel, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: host})
		if err != nil {
			t.Fatalf("SelectForRoute: %v", err)
		}
		c, dErr := m.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(host+":443"))
		if dErr == nil {
			_ = c.Close()
		}
		rel()
	}

	snap := g.Snapshot()
	drained := false
	for _, a := range snap.Arms {
		if a.Name == "smux" && a.Drained && a.AutoRollbacks >= 1 {
			drained = true
		}
	}
	if !drained {
		t.Fatalf("expected regressing arm smux to auto-rollback, snapshot=%+v", snap.Arms)
	}
	// Drained arm must no longer receive traffic or idle connection retention.
	refsAfter, _ := g.References()
	if slices.Contains(refsAfter, "cfg-smux") {
		t.Fatalf("drained arm cfg-smux must be dropped from References(), got %v", refsAfter)
	}

	if err := g.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	rawLog, err := os.ReadFile(filepath.Join(dir, "active.jsonl"))
	if err != nil {
		t.Fatalf("read active.jsonl: %v", err)
	}
	s := string(rawLog)
	for _, want := range []string{`"ab_auto_rollback"`, `"ab_metric_rollup"`, `"ab_flow_sample"`, `"mux-2026-11"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("expected %s in Clio active.jsonl, got:\n%s", want, s)
		}
	}
}

func TestABTestPairedDestinationGuardrailAndDeferredTelemetry(t *testing.T) {
	base := filepath.Join(t.TempDir(), "Application Support", "Stormbird")
	ctrl := &stubOut{tag: "cfg-control"}
	treat := &stubOut{tag: "cfg-treat"}
	ctx := filemanager.WithDefault(context.Background(), base, base, 0, 0)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &stubMgr{
		m: map[string]adapter.Outbound{
			"cfg-control": ctrl,
			"cfg-treat":   treat,
		},
	})

	// Reject duplicate targets and self-reference.
	if _, err := New(ctx, nil, log.NewNOPFactory().NewLogger("ab"), "ab-dup", Options{
		ControlArm: "control",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "cfg-control", Weight: 50},
			{Name: "treat", Outbound: "cfg-control", Weight: 50},
		},
	}); err == nil {
		t.Fatalf("expected error for duplicate arm outbound")
	}
	if _, err := New(ctx, nil, log.NewNOPFactory().NewLogger("ab"), "ab-self", Options{
		ControlArm: "control",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "cfg-control", Weight: 50},
			{Name: "treat", Outbound: "ab-self", Weight: 50},
		},
	}); err == nil {
		t.Fatalf("expected error for self-referencing arm")
	}

	raw, err := New(ctx, nil, log.NewNOPFactory().NewLogger("ab"), "ab-paired", Options{
		ExperimentID: "paired-test",
		ControlArm:   "control",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "cfg-control", Weight: 20},
			{Name: "treatment", Outbound: "cfg-treat", Weight: 80},
		},
		Guardrail: GuardrailOptions{
			MinFlows:        6,
			MaxErrorRate:    0.50,
			MaxTTFBRatio:    2.0,
			RollbackCooloff: badoption.Duration(10 * time.Minute),
		},
		Telemetry: TelemetryOptions{
			Dir: "ab-telemetry",
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	// New() must NOT create telemetry directory before StartStateStarted (config check safety).
	resolvedDir := filepath.Join(base, "ab-telemetry")
	if _, statErr := os.Stat(resolvedDir); !os.IsNotExist(statErr) {
		t.Fatalf("New() touched telemetry dir before Start: %v", statErr)
	}

	scope := adapter.NewScope(ctx, log.NewNOPFactory().NewLogger("ab"))
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := g.Start(adapter.StartStateStarted, scope); err != nil {
		t.Fatalf("Started: %v", err)
	}
	defer g.Close()
	if _, statErr := os.Stat(resolvedDir); statErr != nil {
		t.Fatalf("expected StartStateStarted to create telemetry dir: %v", statErr)
	}

	ctrlArm := g.arms[0]
	treatArm := g.arms[1]

	// Heterogeneous destination mix: fast gstatic on control (100ms), slower LLM APIs on treatment (600ms).
	// Must NOT trigger false ttfb_regression_vs_control rollback!
	for i := 0; i < 10; i++ {
		g.recordOutcome(ctrlArm, g.membershipRevision, g.experimentID, N.NetworkTCP, fmt.Sprintf("gstatic-%d.example.test", i), time.Millisecond, 100*time.Millisecond, 150*time.Millisecond, 1024, 512, tcpinfo.Snapshot{}, nil)
		g.recordOutcome(treatArm, g.membershipRevision, g.experimentID, N.NetworkTCP, fmt.Sprintf("llm-%d.example.test", i), time.Millisecond, 600*time.Millisecond, 700*time.Millisecond, 1024, 512, tcpinfo.Snapshot{}, nil)
	}
	snap := g.Snapshot()
	if snap.Arms[1].Drained {
		t.Fatalf("heterogeneous destination mix must not false-drain treatment: %+v", snap.Arms[1])
	}

	// Paired destination regression across >=3 shared destinations MUST trigger rollback.
	for _, host := range []string{"shared-a.example.test", "shared-b.example.test", "shared-c.example.test"} {
		g.recordOutcome(ctrlArm, g.membershipRevision, g.experimentID, N.NetworkTCP, host, time.Millisecond, 100*time.Millisecond, 120*time.Millisecond, 1024, 512, tcpinfo.Snapshot{}, nil)
		g.recordOutcome(treatArm, g.membershipRevision, g.experimentID, N.NetworkTCP, host, time.Millisecond, 400*time.Millisecond, 420*time.Millisecond, 1024, 512, tcpinfo.Snapshot{}, nil)
	}
	snap = g.Snapshot()
	if !snap.Arms[1].Drained || snap.Arms[1].DrainReason != "ttfb_regression_vs_control" {
		t.Fatalf("expected paired destination regression drain, got %+v", snap.Arms[1])
	}
}

func TestABTestBaselineArm5050ComparisonDrainsCandidate(t *testing.T) {
	ctrl := &stubOut{tag: "proxy-control"}
	base := &stubOut{tag: "proxy-v2"}
	cand := &stubOut{tag: "proxy-v2-cand"}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), &stubMgr{
		m: map[string]adapter.Outbound{
			"proxy-control": ctrl,
			"proxy-v2":      base,
			"proxy-v2-cand": cand,
		},
	})
	raw, err := New(ctx, nil, log.NewNOPFactory().NewLogger("ab"), "proxy", Options{
		ExperimentID: "single-var-5050",
		ControlArm:   "control",
		BaselineArm:  "treatment",
		BucketBy:     "destination",
		Arms: []ArmOptions{
			{Name: "control", Outbound: "proxy-control", Weight: 0},
			{Name: "treatment", Outbound: "proxy-v2", Weight: 50},
			{Name: "candidate", Outbound: "proxy-v2-cand", Weight: 50},
		},
		Guardrail: GuardrailOptions{
			MinFlows:        4,
			MaxErrorRate:    0.50,
			MaxTTFBRatio:    2.0,
			RollbackCooloff: badoption.Duration(10 * time.Minute),
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g := raw.(*Group)
	scope := adapter.NewScope(ctx, log.NewNOPFactory().NewLogger("ab"))
	if err := g.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := g.Start(adapter.StartStateStarted, scope); err != nil {
		t.Fatalf("Started: %v", err)
	}
	defer g.Close()

	baseArm := g.arms[1]
	candArm := g.arms[2]
	// Candidate is 3x slower than 50%-weighted treatment baseline across 4 shared hosts
	// (even though control arm has weight 0 and 0 samples).
	for _, host := range []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test"} {
		g.recordOutcome(baseArm, g.membershipRevision, g.experimentID, N.NetworkTCP, host, time.Millisecond, 100*time.Millisecond, 120*time.Millisecond, 1024, 512, tcpinfo.Snapshot{}, nil)
		g.recordOutcome(candArm, g.membershipRevision, g.experimentID, N.NetworkTCP, host, time.Millisecond, 350*time.Millisecond, 400*time.Millisecond, 1024, 512, tcpinfo.Snapshot{}, nil)
	}
	snap := g.Snapshot()
	if snap.BaselineArm != "treatment" {
		t.Fatalf("BaselineArm=%q want treatment", snap.BaselineArm)
	}
	if !snap.Arms[2].Drained || snap.Arms[2].DrainReason != "ttfb_regression_vs_control" {
		t.Fatalf("expected candidate drained against treatment baseline, got %+v", snap.Arms[2])
	}
	if snap.Arms[1].Drained {
		t.Fatalf("baseline treatment arm must remain active, got %+v", snap.Arms[1])
	}
}

type armErrorConn struct {
	N.ExtendedConn
	errs [4]error
}

func (c *armErrorConn) Read([]byte) (int, error)     { return 0, c.errs[0] }
func (c *armErrorConn) ReadBuffer(*buf.Buffer) error { return c.errs[1] }
func (c *armErrorConn) Write([]byte) (int, error)    { return 0, c.errs[2] }
func (c *armErrorConn) WriteBuffer(b *buf.Buffer) error {
	b.Release()
	return c.errs[3]
}

func TestArmConnFirstError(t *testing.T) {
	methods := []struct {
		name string
		call func(*armConn) error
	}{
		{"Read", func(c *armConn) error { _, err := c.Read(nil); return err }},
		{"ReadBuffer", func(c *armConn) error {
			b := buf.New()
			defer b.Release()
			return c.ReadBuffer(b)
		}},
		{"Write", func(c *armConn) error { _, err := c.Write(nil); return err }},
		{"WriteBuffer", func(c *armConn) error { return c.WriteBuffer(buf.New()) }},
	}
	errs := [4]error{
		&net.OpError{Op: "read", Err: io.ErrClosedPipe},
		io.ErrClosedPipe,
		&os.PathError{Op: "write", Path: "test", Err: net.ErrClosed},
		net.ErrClosed,
	}
	check := func(t *testing.T, c *armConn, want error) {
		t.Helper()
		got := c.firstErr.Load()
		if got == nil || *got != want {
			t.Fatalf("firstErr = %v, want %v", got, want)
		}
	}
	for first, method := range methods {
		t.Run(method.name, func(t *testing.T) {
			raw := &armErrorConn{errs: [4]error{io.EOF, fmt.Errorf("wrapped: %w", io.EOF), io.EOF, io.EOF}}
			c := &armConn{ExtendedConn: raw}
			for _, m := range methods {
				if err := m.call(c); !errors.Is(err, io.EOF) {
					t.Fatalf("%s: expected EOF, got %v", m.name, err)
				}
			}
			if c.firstErr.Load() != nil {
				t.Fatal("EOF recorded as first error")
			}
			raw.errs = errs
			if err := method.call(c); err != errs[first] {
				t.Fatalf("first call error = %v, want %v", err, errs[first])
			}
			for i, m := range methods {
				if err := m.call(c); err != errs[i] {
					t.Fatalf("%s error = %v, want %v", m.name, err, errs[i])
				}
				check(t, c, errs[first])
			}
			var wg sync.WaitGroup
			for i, m := range methods {
				wg.Go(func() {
					if err := m.call(c); err != errs[i] {
						t.Errorf("%s error = %v, want %v", m.name, err, errs[i])
					}
				})
			}
			wg.Wait()
			check(t, c, errs[first])
		})
	}
	t.Run("ConcurrentFirstError", func(t *testing.T) {
		c := &armConn{ExtendedConn: &armErrorConn{errs: errs}}
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i, m := range methods {
			wg.Go(func() {
				<-start
				if err := m.call(c); err != errs[i] {
					t.Errorf("%s error = %v, want %v", m.name, err, errs[i])
				}
			})
		}
		close(start)
		wg.Wait()
		got := c.firstErr.Load()
		if got == nil || !slices.Contains(errs[:], *got) {
			t.Fatalf("firstErr did not record one of the errors: %v", got)
		}
		for _, m := range methods {
			m.call(c)
			check(t, c, *got)
		}
	})
}
