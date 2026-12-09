package tiersticky

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/extension/stormbird/tcpinfo"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func assertInflight(t *testing.T, ls *leafState, want map[string]int64) {
	t.Helper()
	i := ls.inflight
	i.mu.Lock()
	defer i.mu.Unlock()
	var total int64
	for _, n := range want {
		total += n
	}
	if got := i.Load(); got != total || !maps.Equal(i.byDestination, want) {
		t.Fatalf("%s inflight: total=%d destinations=%v, want total=%d destinations=%v", ls.tag, got, i.byDestination, total, want)
	}
}

func TestStickySpillCountsOnlyPinnedDestination(t *testing.T) {
	a, b := newFakeOutbound("a"), newFakeOutbound("b")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds:              []string{"a", "b"},
		Default:                "a",
		DispatchMode:           "p2c_weighted",
		DestinationStickiness:  badoption.Duration(time.Minute),
		StickySpillConcurrency: 3,
	})
	defer cleanup()

	la, lb := g.leaves["a"], g.leaves["b"]
	pin := func(host string) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.putStickyLocked(host, "a", g.now().Add(time.Minute))
	}
	selectRoute := func(host string, want string, hit, spill uint64) adapter.Outbound {
		t.Helper()
		before := g.Snapshot().Stickiness
		out, release, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Domain: host})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(release)
		after := g.Snapshot().Stickiness
		if out.Tag() != want || after.Hit-before.Hit != hit || after.SpillConcurrency-before.SpillConcurrency != spill || after.SpillDegraded != before.SpillDegraded {
			t.Fatalf("route %s: tag=%s counters before=%+v after=%+v, want tag=%s hit=%d spill=%d", host, out.Tag(), before, after, want, hit, spill)
		}
		return out
	}
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	dial := func(out adapter.Outbound, host string) {
		t.Helper()
		c, err := out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr(host+":443"))
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}

	for _, host := range []string{"other1.example", "other2.example", "other3.example", "other4.example"} {
		pin(host)
		dial(selectRoute(host, "a", 1, 0), host)
	}
	want := map[string]int64{"other1.example": 1, "other2.example": 1, "other3.example": 1, "other4.example": 1}
	assertInflight(t, la, want)
	host := "pinned.example"
	pin(host)
	var pinned adapter.Outbound
	for n := int64(1); n <= 3; n++ {
		pinned = selectRoute(host, "a", 1, 0)
		dial(pinned, host)
		want[host] = n
		assertInflight(t, la, want)
	}
	selectRoute(host, "b", 0, 1)
	// A previously selected route can still dial, racing with newer selections.
	dial(pinned, host)
	want[host] = 4
	assertInflight(t, la, want)
	pin(host)
	selectRoute(host, "b", 0, 1)
	assertInflight(t, lb, nil)
	for _, c := range conns {
		_ = c.Close()
		_ = c.Close()
	}
	assertInflight(t, la, nil)
	pin(host)
	selectRoute(host, "a", 1, 0)
}

func TestInflightSingleDialAndPacketCleanup(t *testing.T) {
	a := newFakeOutbound("a")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a}, Options{Outbounds: []string{"a"}})
	defer cleanup()
	ls := g.leaves["a"]
	dest := M.ParseSocksaddr("shared.example:443")
	ctx := context.Background()
	tcp, releaseTCP, err := g.SelectForRoute(N.NetworkTCP, adapter.InboundContext{Destination: dest})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseTCP()
	udp, releaseUDP, err := g.SelectForRoute(N.NetworkUDP, adapter.InboundContext{Destination: dest})
	if err != nil {
		t.Fatal(err)
	}
	defer releaseUDP()

	c, err := tcp.DialContext(ctx, N.NetworkTCP, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p, err := udp.ListenPacket(ctx, dest)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	assertInflight(t, ls, map[string]int64{"shared.example": 2})

	fail := errors.New("dial failed")
	a.setErr(fail)
	a.setUDPErr(fail)
	if _, err := tcp.DialContext(ctx, N.NetworkTCP, dest); !errors.Is(err, fail) {
		t.Fatalf("TCP error: %v", err)
	}
	if _, err := udp.ListenPacket(ctx, dest); !errors.Is(err, fail) {
		t.Fatalf("UDP error: %v", err)
	}
	assertInflight(t, ls, map[string]int64{"shared.example": 2})
	_ = c.Close()
	_ = c.Close()
	assertInflight(t, ls, map[string]int64{"shared.example": 1})
	_ = p.Close()
	_ = p.Close()
	assertInflight(t, ls, nil)
}

type controlledRaceDialer struct {
	N.Dialer
	started chan struct{}
	result  chan error
	// Some dialers may finish successfully despite cancellation of the hedge.
	lateConn net.Conn
	parent   context.Context
}

func (d *controlledRaceDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	close(d.started)
	if d.lateConn != nil {
		select {
		case <-d.result:
			return d.lateConn, nil
		case <-d.parent.Done():
			return nil, d.parent.Err()
		}
	}
	select {
	case err := <-d.result:
		if err != nil {
			return nil, err
		}
		return d.Dialer.DialContext(ctx, network, destination)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestInflightStaggeredRaceCleanup(t *testing.T) {
	for _, scenario := range []string{"primary_wins", "racer_wins", "successful_loser", "both_fail", "canceled", "terminal_pin_error"} {
		t.Run(scenario, func(t *testing.T) {
			a, b := newFakeOutbound("a"), newFakeOutbound("b")
			g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
				Outbounds:   []string{"a", "b"},
				StaggerRace: StaggerRaceOptions{Enabled: true, MinDelay: badoption.Duration(time.Millisecond), MaxDelay: badoption.Duration(time.Millisecond)},
			})
			defer cleanup()
			la, lb := g.leaves["a"], g.leaves["b"]
			da := &controlledRaceDialer{Dialer: a, started: make(chan struct{}), result: make(chan error, 1)}
			db := &controlledRaceDialer{Dialer: b, started: make(chan struct{}), result: make(chan error, 1)}
			r := &routedLeafOutbound{group: g, primary: la, primaryDial: da, racer: lb, racerDial: db, destHost: "race.example", network: N.NetworkTCP}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var latePeer net.Conn
			if scenario == "successful_loser" {
				db.lateConn, latePeer = net.Pipe()
				db.parent = ctx
				defer db.lateConn.Close()
				defer latePeer.Close()
			}
			type result struct {
				conn net.Conn
				err  error
			}
			done := make(chan result, 1)
			go func() {
				c, err := r.dialStaggeredRace(ctx, N.NetworkTCP, M.ParseSocksaddr("race.example:443"))
				done <- result{c, err}
			}()
			for _, ch := range []chan struct{}{da.started, db.started} {
				select {
				case <-ch:
				case <-ctx.Done():
					t.Fatal("race leg did not start")
				}
			}
			want := map[string]int64{"race.example": 1}
			assertInflight(t, la, want)
			assertInflight(t, lb, want)
			var winner, loser *leafState
			fail := errors.New("entry failed")
			switch scenario {
			case "primary_wins", "successful_loser":
				da.result <- nil
				winner, loser = la, lb
			case "racer_wins":
				db.result <- nil
				winner, loser = lb, la
			case "both_fail":
				da.result <- fail
				db.result <- fail
			case "canceled":
				cancel()
			case "terminal_pin_error":
				da.result <- ErrExitPinnedUnavailable
			}
			var res result
			select {
			case res = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("race did not return")
			}
			if winner != nil {
				if res.err != nil || res.conn == nil {
					t.Fatalf("race result: %+v", res)
				}
				defer res.conn.Close()
				if got := res.conn.(*observedLeafConn).ls; got != winner {
					t.Fatalf("winner: %s, want %s", got.tag, winner.tag)
				}
				assertInflight(t, winner, want)
				if scenario == "successful_loser" {
					// The canceled leg is still in flight until it returns.
					assertInflight(t, loser, want)
					db.result <- nil
					_ = latePeer.SetReadDeadline(time.Now().Add(5 * time.Second))
					if _, err := latePeer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
						t.Fatalf("late successful loser was not closed: %v", err)
					}
				}
				waitInflightEmpty(t, loser)
				_ = res.conn.Close()
			} else {
				wantErr := fail
				if scenario == "canceled" {
					wantErr = context.Canceled
				} else if scenario == "terminal_pin_error" {
					wantErr = ErrExitPinnedUnavailable
				}
				if !errors.Is(res.err, wantErr) || res.conn != nil {
					t.Fatalf("race result: %+v, want %v", res, wantErr)
				}
			}
			waitInflightEmpty(t, la)
			waitInflightEmpty(t, lb)
		})
	}
}

func waitInflightEmpty(t *testing.T, ls *leafState) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for ls.inflight.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	assertInflight(t, ls, nil)
}

func TestPassiveDeliveryRequiresKernelRate(t *testing.T) {
	a, b := newFakeOutbound("a"), newFakeOutbound("b")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds:             []string{"a", "b"},
		Default:               "a",
		DispatchMode:          "p2c_weighted",
		DestinationStickiness: badoption.Duration(time.Minute),
		Failover:              FailoverOptions{ThroughputFloorKbps: 256},
	})
	defer cleanup()
	la, lb := g.leaves["a"], g.leaves["b"]
	g.mu.Lock()
	la.tcp.hasSample, lb.tcp.hasSample = true, true
	la.tcp.ewmaMillis, lb.tcp.ewmaMillis = 200, 200
	host := "idle.example"
	g.putStickyLocked(host, "a", g.now().Add(time.Minute))
	g.mu.Unlock()
	for _, snap := range []tcpinfo.Snapshot{{}, {Valid: true}, {DeliveryRateBps: 16000}} {
		g.recordPassiveTransport(la, N.NetworkTCP, snap, 64*1024, 30*time.Second)
		g.mu.Lock()
		hasDelivery, kbps, score := la.tcp.hasDelivery, la.tcp.deliveryKbps, g.scoreLocked(la, N.NetworkTCP, g.now())
		before := g.stickyTotals
		p, _, err := g.chooseForRouteLocked(N.NetworkTCP, host)
		after := g.stickyTotals
		g.mu.Unlock()
		if hasDelivery || kbps != 0 || score != 200 {
			t.Fatalf("invalid delivery sample %+v set hasDelivery=%v rate=%v score=%v", snap, hasDelivery, kbps, score)
		}
		if err != nil || p != la || after.Hit != before.Hit+1 || after.SpillDegraded != before.SpillDegraded {
			t.Fatalf("idle sample caused sticky spill: leaf=%v err=%v before=%+v after=%+v", p, err, before, after)
		}
	}
	g.recordPassiveTransport(la, N.NetworkTCP, tcpinfo.Snapshot{Valid: true, DeliveryRateBps: 16000}, 64*1024, 30*time.Second)
	// Unknown samples must also leave an existing valid delivery EWMA alone.
	g.recordPassiveTransport(la, N.NetworkTCP, tcpinfo.Snapshot{}, 64*1024, 30*time.Second)
	g.mu.Lock()
	hasDelivery, kbps, score := la.tcp.hasDelivery, la.tcp.deliveryKbps, g.scoreLocked(la, N.NetworkTCP, g.now())
	before := g.stickyTotals
	p, _, err := g.chooseForRouteLocked(N.NetworkTCP, host)
	after := g.stickyTotals
	g.mu.Unlock()
	if !hasDelivery || kbps != 16 || score != 3200 {
		t.Fatalf("valid low rate: hasDelivery=%v rate=%v score=%v", hasDelivery, kbps, score)
	}
	if err != nil || p != lb || after.SpillDegraded != before.SpillDegraded+1 {
		t.Fatalf("expected degraded spill: leaf=%v err=%v before=%+v after=%+v", p, err, before, after)
	}
}
