package route

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type snapshotOutbounds struct {
	adapter.OutboundManager
	accept func(net.Conn, adapter.InboundContext, N.CloseHandlerFunc)
}
type snapshotOutbound struct {
	adapter.Outbound
	tag     string
	manager snapshotOutbounds
}

func (o snapshotOutbound) Tag() string { return o.tag }
func (o snapshotOutbound) NewConnection(_ context.Context, conn net.Conn, m adapter.InboundContext, close N.CloseHandlerFunc) {
	o.manager.accept(conn, m, close)
}

func (snapshotOutbound) Network() []string { return []string{"tcp", "udp"} }
func (o snapshotOutbounds) Outbound(tag string) (adapter.Outbound, bool) {
	if tag == "a" || tag == "b" {
		return snapshotOutbound{tag: tag, manager: o}, true
	}
	return nil, false
}

type snapshotNetwork struct{ adapter.NetworkManager }

func (snapshotNetwork) Initialize([]adapter.RuleSet) {}

type snapshotSet struct {
	adapter.RuleSet
	refs     atomic.Int32
	metadata adapter.RuleSetMetadata
}

func (s *snapshotSet) IncRef()                           { s.refs.Add(1) }
func (s *snapshotSet) DecRef()                           { s.refs.Add(-1) }
func (s *snapshotSet) Metadata() adapter.RuleSetMetadata { return s.metadata }

func snapshotRule(tag string) option.Rule {
	var rule option.Rule
	rule.Type = C.RuleTypeDefault
	rule.DefaultOptions.DomainSuffix = []string{"example.org"}
	rule.DefaultOptions.Action = C.RuleActionTypeRoute
	rule.DefaultOptions.RouteOptions.Outbound = tag
	return rule
}

func snapshotCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func snapshotRouter(t *testing.T, baseline ...option.Rule) (*Router, *adapter.Scope, *snapshotSet) {
	t.Helper()
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), snapshotOutbounds{})
	ctx = service.ContextWith[adapter.NetworkManager](ctx, snapshotNetwork{})
	r := NewRouter(ctx, log.NewNOPFactory(), option.RouteOptions{Rules: baseline}, option.DNSOptions{})
	r.ctx = service.ContextWith[adapter.Router](ctx, r)
	set := new(snapshotSet)
	r.ruleSetMap["shared"] = set
	snapshotCheck(t, r.Initialize(baseline, nil))
	snapshotCheck(t, r.ValidateRuleActions())
	scope := adapter.NewScope(ctx, r.logger)
	t.Cleanup(func() { snapshotCheck(t, scope.Close()) })
	snapshotCheck(t, r.Start(adapter.StartStateStart, scope))
	return r, scope, set
}

func snapshotMatch(r *Router) (string, error) {
	s := r.acquireRouteSnapshot()
	defer s.Drop()
	metadata := adapter.InboundContext{Domain: "www.example.org", Network: "tcp"}
	rule, _, _, _, err := r.matchRule(r.ctx, s.Rules, &metadata, nil, nil)
	if err != nil {
		return "", err
	}
	if rule == nil {
		return "", errors.New("no matching rule")
	}
	tag := rule.Action().(*R.RuleActionRoute).Outbound
	if len(s.Rules) == 2 && (tag == "a" && metadata.Destination.Port != 80 || tag == "b" && metadata.Destination.Port != 443) {
		return "", errors.New("mixed route options and target from different snapshots")
	}
	return tag, nil
}

func TestRouteSnapshotTransaction(t *testing.T) {
	r, _, _ := snapshotRouter(t, snapshotRule("a"))
	baseline := r.activeRoutes.Load()
	assert := func(tag string, generation uint64, digest byte) {
		t.Helper()
		got, err := snapshotMatch(r)
		snapshotCheck(t, err)
		want := RouteSnapshotStatus{Generation: generation, Digest: [32]byte{digest}, RuleCount: 1}
		if got != tag || r.RouteSnapshotStatus() != want {
			t.Fatalf("matched %q, status %+v", got, r.RouteSnapshotStatus())
		}
	}
	for i := uint64(1); i <= 2; i++ {
		candidate := snapshotRule("b")
		p, err := r.PrepareRouteSnapshot(t.Context(), []option.Rule{candidate}, [32]byte{42})
		snapshotCheck(t, err)
		candidate.DefaultOptions.DomainSuffix[0] = "changed"
		assert("a", 0, 0)
		snapshotCheck(t, p.Commit())
		assert("b", i, 42)
		r.Rules()[0] = nil
		assert("b", i, 42)
		if _, err = r.PrepareRouteSnapshot(t.Context(), nil, [32]byte{}); !errors.Is(err, ErrRouteSnapshotBusy) {
			t.Fatal(err)
		}
		if i == 1 {
			snapshotCheck(t, p.Revert())
			if r.activeRoutes.Load() != baseline {
				t.Fatal("predecessor rebuilt")
			}
			assert("a", 0, 0)
		} else {
			snapshotCheck(t, p.Release())
			if !errors.Is(p.Revert(), ErrRouteSnapshotClosed) {
				t.Fatal("stale transaction reverted")
			}
			assert("b", i, 42)
		}
	}
}

func TestRouteSnapshotValidation(t *testing.T) {
	r, _, set := snapshotRouter(t, snapshotRule("a"))
	baseline := r.activeRoutes.Load()
	invalid := snapshotRule("b")
	invalid.DefaultOptions.DomainSuffix = []string{""}
	process := snapshotRule("b")
	process.DefaultOptions.ProcessName = []string{"app"}
	neighbor := snapshotRule("b")
	neighbor.DefaultOptions.SourceHostname = []string{"host"}
	nested := snapshotRule("b")
	nested.Type = C.RuleTypeLogical
	nested.LogicalOptions.Mode = C.LogicalTypeOr
	nested.LogicalOptions.RuleAction = nested.DefaultOptions.RuleAction
	nested.LogicalOptions.Rules = []option.Rule{snapshotRule("b")}
	missingSet := snapshotRule("b")
	missingSet.DefaultOptions.RuleSet = []string{"missing"}
	shared := snapshotRule("b")
	shared.DefaultOptions.RuleSet = []string{"shared"}
	r.ruleSetMap["process"] = &snapshotSet{metadata: adapter.RuleSetMetadata{ContainsProcessRule: true}}
	processSet := snapshotRule("b")
	processSet.DefaultOptions.RuleSet = []string{"process"}
	badAction := snapshotRule("b")
	badAction.DefaultOptions.Action = "unknown"
	for name, rule := range map[string]option.Rule{
		"process set":    processSet,
		"empty target":   snapshotRule(""),
		"unknown target": snapshotRule("unknown"),
		"domain":         invalid,
		"process":        process,
		"neighbor":       neighbor,
		"nested":         nested,
		"startup":        missingSet,
		"action":         badAction,
	} {
		t.Run(name, func(t *testing.T) {
			p, err := r.PrepareRouteSnapshot(t.Context(), []option.Rule{shared, rule}, [32]byte{})
			if err == nil || errors.Is(err, ErrRouteSnapshotBusy) || p != nil || r.activeRoutes.Load() != baseline || set.refs.Load() != 0 {
				t.Fatalf("invalid prepare: %v, refs %d", err, set.refs.Load())
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := r.PrepareRouteSnapshot(ctx, nil, [32]byte{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	p, err := r.PrepareRouteSnapshot(t.Context(), []option.Rule{shared}, [32]byte{})
	snapshotCheck(t, err)
	snapshotCheck(t, p.Release())
	if set.refs.Load() != 0 || r.activeRoutes.Load() != baseline {
		t.Fatal("discard changed baseline or leaked rule")
	}
}

func TestRouteSnapshotOwnership(t *testing.T) {
	rule := snapshotRule("a")
	rule.DefaultOptions.RuleSet = []string{"shared"}
	r, scope, set := snapshotRouter(t, rule)
	checkRefs := func(want int32) {
		t.Helper()
		if got := set.refs.Load(); got != want {
			t.Fatalf("shared set has %d references, want %d", got, want)
		}
	}
	checkRefs(1)
	for _, revert := range []bool{true, false} {
		p, err := r.PrepareRouteSnapshot(t.Context(), []option.Rule{rule}, [32]byte{})
		snapshotCheck(t, err)
		checkRefs(2)
		before := r.acquireRouteSnapshot()
		snapshotCheck(t, p.Commit())
		after := r.acquireRouteSnapshot()
		if revert {
			snapshotCheck(t, p.Revert())
		} else {
			snapshotCheck(t, p.Release())
		}
		checkRefs(2)
		snapshotCheck(t, before.Drop())
		snapshotCheck(t, after.Drop())
		checkRefs(1)
	}
	p, err := r.PrepareRouteSnapshot(t.Context(), []option.Rule{rule}, [32]byte{})
	snapshotCheck(t, err)
	snapshotCheck(t, p.Commit())
	checkRefs(2)
	snapshotCheck(t, scope.Close())
	checkRefs(0)
	if !errors.Is(p.Revert(), ErrRouteSnapshotClosed) {
		t.Fatal("shutdown left rollback live")
	}
}

func TestRouteSnapshotConcurrentPrepare(t *testing.T) {
	r, _, _ := snapshotRouter(t, snapshotRule("a"))
	var wg sync.WaitGroup
	winners := make(chan *PreparedRouteSnapshot, 32)
	for range 32 {
		wg.Go(func() {
			p, err := r.PrepareRouteSnapshot(t.Context(), []option.Rule{snapshotRule("b")}, [32]byte{})
			if err == nil {
				winners <- p
			} else if !errors.Is(err, ErrRouteSnapshotBusy) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(winners) != 1 {
		t.Fatalf("got %d transactions", len(winners))
	}
	snapshotCheck(t, (<-winners).Revert())
}

func TestRouteSnapshotConcurrentMatching(t *testing.T) {
	table := func(tag string, port uint16) []option.Rule {
		first := snapshotRule("")
		first.DefaultOptions.Action = C.RuleActionTypeRouteOptions
		first.DefaultOptions.RouteOptionsOptions.OverridePort = port
		return []option.Rule{first, snapshotRule(tag)}
	}
	r, _, _ := snapshotRouter(t, table("a", 80)...)
	candidate := table("b", 443)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	defer func() { close(stop); wg.Wait() }()
	var ready sync.WaitGroup
	ready.Add(8)
	for range 8 {
		wg.Go(func() {
			ready.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				tag, err := snapshotMatch(r)
				if err != nil || (tag != "a" && tag != "b") {
					t.Errorf("match %q: %v", tag, err)
					return
				}
				r.PreMatch(adapter.InboundContext{Domain: "www.example.org", Network: "udp"}, nil)
			}
		})
	}
	ready.Wait()
	for range 200 {
		p, err := r.PrepareRouteSnapshot(t.Context(), candidate, [32]byte{1})
		snapshotCheck(t, err)
		snapshotCheck(t, p.Commit())
		snapshotCheck(t, p.Revert())
	}
}

func TestRouteSnapshotEstablishedConnections(t *testing.T) {
	r, _, _ := snapshotRouter(t, snapshotRule("a"))
	var accept func(net.Conn, adapter.InboundContext, N.CloseHandlerFunc)
	r.outbound = snapshotOutbounds{accept: func(conn net.Conn, m adapter.InboundContext, onClose N.CloseHandlerFunc) { accept(conn, m, onClose) }}
	open := func(want string) func() {
		t.Helper()
		client, server := net.Pipe()
		t.Cleanup(func() { client.Close(); server.Close() })
		var routed net.Conn
		accept = func(conn net.Conn, m adapter.InboundContext, onClose N.CloseHandlerFunc) {
			if m.RouteOutbound != want {
				t.Fatalf("routed to %q, want %q", m.RouteOutbound, want)
			}
			routed = conn
			t.Cleanup(func() { onClose(nil) })
		}
		snapshotCheck(t, r.routeConnection(t.Context(), server, adapter.InboundContext{Domain: "www.example.org"}, nil))
		return func() {
			t.Helper()
			deadline := time.Now().Add(5 * time.Second)
			snapshotCheck(t, client.SetDeadline(deadline))
			snapshotCheck(t, routed.SetDeadline(deadline))
			done := make(chan error, 1)
			go func() { _, err := client.Write([]byte(want)); done <- err }()
			var b [1]byte
			_, err := routed.Read(b[:])
			snapshotCheck(t, <-done)
			snapshotCheck(t, err)
			if string(b[:]) != want {
				t.Fatal("wrong stream")
			}
		}
	}
	a := open("a")
	p, err := r.PrepareRouteSnapshot(t.Context(), []option.Rule{snapshotRule("b")}, [32]byte{1})
	snapshotCheck(t, err)
	snapshotCheck(t, p.Commit())
	b := open("b")
	a()
	snapshotCheck(t, p.Revert())
	a()
	b()
	open("a")()
	p, err = r.PrepareRouteSnapshot(t.Context(), []option.Rule{snapshotRule("b")}, [32]byte{2})
	snapshotCheck(t, err)
	snapshotCheck(t, p.Commit())
	snapshotCheck(t, p.Release())
	a()
	b()
	open("b")()
}
