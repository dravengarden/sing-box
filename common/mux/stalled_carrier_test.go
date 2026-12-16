package mux

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"

	"golang.org/x/net/http2"
)

// tlsRecord builds one TLS record of the given content type.
func tlsRecord(contentType byte, body ...byte) []byte {
	return append([]byte{contentType, 3, 1, byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestTLSHandshakeOnly(t *testing.T) {
	// A ClientHello handshake message: type 1, length 6.
	clientHello := tlsRecord(0x16, 1, 0, 0, 6, 3, 3, 1, 2, 3, 4)
	ccs := tlsRecord(0x14, 1)
	earlyData := tlsRecord(0x17, 0xaa, 0xbb)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for _, test := range []struct {
		name string
		data []byte
		want bool
	}{
		{"empty", nil, true},
		{"client hello", clientHello, true},
		{"client hello and change cipher spec", join(clientHello, ccs), true},
		{"client hello spanning two handshake records", join(clientHello, tlsRecord(0x16, 9, 9)), true},
		{"client hello with its body cut short", clientHello[:12], true},
		{"TLS 1.0 to 1.3 record versions", join([]byte{0x16, 3, 4}, clientHello[3:], []byte{0x16, 3, 3}, clientHello[3:]), true},
		{"one byte", []byte{0x16}, false},
		{"partial record header", clientHello[:3], false},
		{"handshake type not visible", clientHello[:5], false},
		{"handshake length not visible", clientHello[:8], false},
		{"handshake record that is not a client hello", tlsRecord(0x16, 2, 0, 0, 1, 0), false},
		{"handshake header then arbitrary bytes", []byte{0x16, 3, 1, 0, 3, 'G', 'E', 'T'}, false},
		{"empty client hello", tlsRecord(0x16, 1, 0, 0, 0), false},
		{"implausible client hello length", tlsRecord(0x16, 1, 0xff, 0xff, 0xff), false},
		{"partial header after the client hello", join(clientHello, []byte{0x14, 3}), false},
		{"0-RTT early data", join(clientHello, earlyData), false},
		{"application data", earlyData, false},
		{"change cipher spec first", ccs, false},
		{"oversized change cipher spec", join(clientHello, tlsRecord(0x14, 1, 1)), false},
		{"alert", join(clientHello, tlsRecord(0x15, 2, 0)), false},
		{"plaintext HTTP", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), false},
		{"SSH banner", []byte("SSH-2.0-OpenSSH_9.9\r\n"), false},
		{"bad record version", join([]byte{0x16, 3, 5}, clientHello[3:]), false},
		{"SSL 3.0 record version", join([]byte{0x16, 3, 0}, clientHello[3:]), false},
		{"oversized record", join([]byte{0x16, 3, 3, 0x41, 0x01}, clientHello[5:]), false},
	} {
		if got := tlsHandshakeOnly(test.data); got != test.want {
			t.Errorf("%s: tlsHandshakeOnly = %v, want %v", test.name, got, test.want)
		}
	}
}

// clientHello is a minimal replayable first flight.
var clientHello = tlsRecord(0x16, 1, 0, 0, 2, 3, 3)

// fakeCarrier can miss the first PING or all PINGs.
type fakeCarrier struct {
	silent             bool
	answerConfirmation bool
	shutdown           chan error
	shutdowns          atomic.Int32
	drained            atomic.Bool
	pings              atomic.Int32
	retired            atomic.Bool
	closed             atomic.Bool
	closes             atomic.Int32
	state              http2.ClientConnState
	// receiving makes the carrier deliver data while a PING is pending.
	receiving atomic.Bool
	received  atomic.Uint64
}

func (c *fakeCarrier) Received() (uint64, bool) { return c.received.Load(), true }

func (c *fakeCarrier) ID() any { return c }
func (c *fakeCarrier) Retire() { c.retired.Store(true) }

func (c *fakeCarrier) Shutdown(ctx context.Context) error {
	c.shutdowns.Add(1)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-c.shutdown:
		if err != nil {
			return err
		}
		c.closed.Store(true)
		return nil
	}
}

func (c *fakeCarrier) Ping(ctx context.Context) error {
	count := c.pings.Add(1)
	if !c.silent || (count == 2 && c.answerConfirmation) {
		return nil
	}
	<-ctx.Done()
	if c.receiving.Load() {
		c.received.Add(1)
	}
	return ctx.Err()
}

func (c *fakeCarrier) State() http2.ClientConnState {
	state := c.state
	if c.drained.Load() {
		state.StreamsActive = 0
	}
	state.Closed = state.Closed || c.closed.Load()
	return state
}

func (c *fakeCarrier) Close() error {
	c.closes.Add(1)
	c.closed.Store(true)
	return nil
}

func newFakeGuard(carriers ...*fakeCarrier) (*carrierGuard, *atomic.Int32) {
	var checks atomic.Int32
	guard := &carrierGuard{logger: logger.NOP()}
	guard.carriers = func() []muxCarrier {
		checks.Add(1)
		result := make([]muxCarrier, len(carriers))
		for i, carrier := range carriers {
			result[i] = carrier
		}
		return result
	}
	return guard, &checks
}

func TestCarrierCheckRetiresOnlyCarriersThatDoNotAnswer(t *testing.T) {
	healthy := &fakeCarrier{state: http2.ClientConnState{StreamsActive: 3}}
	stalled := &fakeCarrier{silent: true}
	closing := &fakeCarrier{silent: true, state: http2.ClientConnState{Closing: true}}
	guard, checks := newFakeGuard(healthy, stalled, closing)

	start := time.Now()
	done := guard.suspect()
	// Concurrent timeouts join the running check.
	if joined := guard.suspect(); joined != done {
		t.Fatal("a second suspicion started another check")
	}
	// A new stream is held while the check runs, until its own cancellation.
	waitCtx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	guard.wait(waitCtx)
	cancel()
	if waited := time.Since(start); waited < 100*time.Millisecond || waited > time.Second {
		t.Fatalf("waited %v", waited)
	}
	<-done
	if elapsed := time.Since(start); elapsed < carrierPingTimeout || elapsed > carrierCheckTimeout {
		t.Fatalf("check took %v", elapsed)
	}
	if checks.Load() != 1 {
		t.Fatalf("ran %d checks", checks.Load())
	}
	if healthy.retired.Load() || !stalled.retired.Load() {
		t.Fatalf("healthy retired %v, stalled retired %v", healthy.retired.Load(), stalled.retired.Load())
	}
	deadline := time.Now().Add(time.Second)
	for !stalled.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !stalled.closed.Load() || healthy.closed.Load() {
		t.Fatalf("healthy closed %v, stalled closed %v", healthy.closed.Load(), stalled.closed.Load())
	}
	if closing.pings.Load() != 0 || closing.retired.Load() || closing.closed.Load() {
		t.Fatal("a carrier already going away was pinged or closed")
	}
	// A later timeout starts a fresh check.
	<-guard.suspect()
	if checks.Load() != 2 {
		t.Fatalf("ran %d checks", checks.Load())
	}
}

func TestCarrierDrain(t *testing.T) {
	for _, test := range []struct {
		name                  string
		idle                  bool
		respond               bool
		drain                 bool
		closed                bool
		wantPings, wantCloses int32
	}{
		{name: "transient backpressure", respond: true, wantPings: 2},
		{name: "persistent stall", wantPings: 2, wantCloses: 1},
		{name: "idle", idle: true, wantPings: 1, wantCloses: 1},
		{name: "drained during grace", drain: true, wantPings: 1, wantCloses: 1},
		{name: "closed during grace", closed: true, wantPings: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				carrier := &fakeCarrier{silent: true, answerConfirmation: test.respond, shutdown: make(chan error)}
				if !test.idle {
					carrier.state.StreamsActive = 1
				}
				guard, _ := newFakeGuard(carrier)
				guard.pingTimeout = 2 * time.Millisecond
				guard.confirmGrace = 3 * time.Millisecond
				guard.confirmTimeout = 4 * time.Millisecond
				start := time.Now()
				<-guard.suspect()
				synctest.Wait()
				if elapsed := time.Since(start); elapsed != guard.pingTimeout || !carrier.retired.Load() {
					t.Fatalf("retired %v after %v", carrier.retired.Load(), elapsed)
				}
				check := func(pings, closes int32) {
					t.Helper()
					synctest.Wait()
					if carrier.pings.Load() != pings || carrier.closes.Load() != closes {
						t.Fatalf("got %d PINGs and %d closes, want %d and %d", carrier.pings.Load(), carrier.closes.Load(), pings, closes)
					}
				}
				if test.idle {
					check(1, 1)
				} else {
					check(1, 0)
					if test.drain {
						carrier.drained.Store(true)
					}
					if test.closed {
						carrier.closed.Store(true)
					}
					<-guard.suspect()
					check(1, 0)
					time.Sleep(guard.confirmGrace)
					if test.wantPings == 2 {
						check(2, 0)
						<-guard.suspect()
						check(2, 0)
						time.Sleep(guard.confirmTimeout)
					}
				}
				check(test.wantPings, test.wantCloses)
				<-guard.suspect()
				check(test.wantPings, test.wantCloses)
				if test.respond {
					if carrier.shutdowns.Load() != 1 {
						t.Fatalf("got %d graceful shutdowns", carrier.shutdowns.Load())
					}
					close(carrier.shutdown)
					check(2, 0)
				}
				if len(guard.retired) != 0 {
					t.Fatal("closed carrier still tracked")
				}
			})
		})
	}
}

// A carrier that keeps delivering data is never force-closed, however many
// PINGs it misses; once it delivers nothing, the next missed PING closes it.
func TestReceivingCarrierIsKeptUntilItStalls(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		carrier := &fakeCarrier{silent: true, state: http2.ClientConnState{StreamsActive: 1}}
		carrier.receiving.Store(true)
		guard, _ := newFakeGuard(carrier)
		before := ReadGuardStats()
		<-guard.suspect()
		if !carrier.retired.Load() {
			t.Fatal("a carrier that missed its PING still takes new streams")
		}
		const rounds = 20
		time.Sleep(rounds*(carrierConfirmGrace+carrierConfirmTimeout) + time.Second)
		synctest.Wait()
		if carrier.closes.Load() != 0 || carrier.pings.Load() != 1+rounds {
			t.Fatalf("receiving carrier: %d PINGs, %d closes", carrier.pings.Load(), carrier.closes.Load())
		}
		carrier.receiving.Store(false)
		time.Sleep(carrierConfirmGrace + carrierConfirmTimeout)
		synctest.Wait()
		if carrier.closes.Load() != 1 || len(guard.retired) != 0 {
			t.Fatalf("stalled carrier: %d closes, %d tracked", carrier.closes.Load(), len(guard.retired))
		}
		after := ReadGuardStats()
		if after.QuarantinedReceiving-before.QuarantinedReceiving != 1 || after.QuarantinedSilent != before.QuarantinedSilent ||
			after.KeptReceiving-before.KeptReceiving != rounds || after.ForceClosed-before.ForceClosed != 1 {
			t.Fatalf("stats went from %+v to %+v", before, after)
		}
	})
}

// Streams that finish while the carrier is kept release it.
func TestReceivingCarrierClosesWithItsLastStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		carrier := &fakeCarrier{silent: true, state: http2.ClientConnState{StreamsActive: 1}}
		carrier.receiving.Store(true)
		guard, _ := newFakeGuard(carrier)
		before := ReadGuardStats()
		<-guard.suspect()
		time.Sleep(carrierConfirmGrace + carrierConfirmTimeout + time.Second)
		carrier.drained.Store(true)
		time.Sleep(carrierConfirmGrace)
		synctest.Wait()
		if carrier.closes.Load() != 1 || len(guard.retired) != 0 || ReadGuardStats().ForceClosed != before.ForceClosed {
			t.Fatalf("%d closes, %d tracked", carrier.closes.Load(), len(guard.retired))
		}
	})
}

func TestCarrierShutdownFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		carrier := &fakeCarrier{
			silent:             true,
			answerConfirmation: true,
			shutdown:           make(chan error, 1),
			state:              http2.ClientConnState{StreamsActive: 1},
		}
		carrier.shutdown <- io.ErrClosedPipe
		guard, _ := newFakeGuard(carrier)
		<-guard.suspect()
		time.Sleep(carrierConfirmGrace)
		synctest.Wait()
		if carrier.shutdowns.Load() != 1 || carrier.closes.Load() != 1 || len(guard.retired) != 0 {
			t.Fatalf("shutdowns %d, closes %d, tracked %d", carrier.shutdowns.Load(), carrier.closes.Load(), len(guard.retired))
		}
	})
}

// Introspection creates a new wrapper for the same connection on each sweep.
type carrierSnapshot struct{ muxCarrier }

func TestCarrierGuardClose(t *testing.T) {
	for _, stage := range []string{"grace", "confirmation", "shutdown"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				carrier := &fakeCarrier{silent: true, answerConfirmation: stage == "shutdown", state: http2.ClientConnState{StreamsActive: 1}}
				guard := &carrierGuard{logger: logger.NOP(), carriers: func() []muxCarrier {
					return []muxCarrier{&carrierSnapshot{carrier}}
				}}
				<-guard.suspect()
				synctest.Wait()
				pings := int32(1)
				if stage != "grace" {
					time.Sleep(carrierConfirmGrace)
					synctest.Wait()
					pings++
				}
				if (carrier.shutdowns.Load() == 1) != (stage == "shutdown") {
					t.Fatalf("unexpected shutdown count %d", carrier.shutdowns.Load())
				}
				<-guard.suspect()
				guard.Close()
				guard.Close()
				synctest.Wait()
				if carrier.pings.Load() != pings || carrier.closes.Load() != 1 || len(guard.retired) != 0 {
					t.Fatalf("PINGs %d (want %d), closes %d, tracked %d", carrier.pings.Load(), pings, carrier.closes.Load(), len(guard.retired))
				}
			})
		})
	}
}

func TestCarrierGuardResetDuringCheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := &fakeCarrier{silent: true}
		guard, _ := newFakeGuard(old)
		first := guard.suspect()
		synctest.Wait()
		if old.pings.Load() != 1 {
			t.Fatal("initial PING did not start")
		}
		guard.Reset()
		fresh := &fakeCarrier{silent: true, state: http2.ClientConnState{StreamsActive: 1}}
		guard.carriers = func() []muxCarrier { return []muxCarrier{fresh} }
		second := guard.suspect()
		<-first
		synctest.Wait()
		if second == first || guard.suspect() != second || old.retired.Load() {
			t.Fatal("cancelled check interfered with the next check")
		}
		<-second
		guard.Reset()
		synctest.Wait()
		if !fresh.retired.Load() || fresh.closes.Load() != 1 || fresh.pings.Load() != 1 {
			t.Fatal("reset did not close the new carrier during grace")
		}
		guard.Close()
		guard.Reset()
		guard.carriers = func() []muxCarrier { return []muxCarrier{old} }
		<-guard.suspect()
		if old.pings.Load() != 1 {
			t.Fatal("reset reactivated a closed guard")
		}
	})
}

// A carrier that blocks the check itself does not hold new streams longer
// than the check's bound.
func TestCarrierCheckIsBounded(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	guard := &carrierGuard{logger: logger.NOP()}
	guard.carriers = func() []muxCarrier {
		<-block
		return nil
	}
	start := time.Now()
	<-guard.suspect()
	if elapsed := time.Since(start); elapsed < carrierCheckTimeout || elapsed > carrierCheckTimeout+time.Second {
		t.Fatalf("check settled after %v", elapsed)
	}
}

// Waiting on a check never spends the part of a dial's deadline sing-mux
// needs to open the stream; short-deadline dials such as probes never wait.
func TestGuardWaitLeavesTheDialBudget(t *testing.T) {
	guard, _ := newFakeGuard(&fakeCarrier{silent: true})
	done := guard.suspect()
	defer func() { <-done }()

	probe, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	start := time.Now()
	guard.wait(probe)
	cancel()
	if waited := time.Since(start); waited > 50*time.Millisecond {
		t.Fatalf("probe waited %v", waited)
	}
	dial, cancel := context.WithTimeout(context.Background(), guardWaitMargin+300*time.Millisecond)
	start = time.Now()
	guard.wait(dial)
	waited := time.Since(start)
	remaining := time.Until(func() time.Time { deadline, _ := dial.Deadline(); return deadline }())
	cancel()
	if waited < 250*time.Millisecond || waited > time.Second || remaining < guardWaitMargin-50*time.Millisecond {
		t.Fatalf("waited %v, left %v", waited, remaining)
	}
}

// newStallReplay returns a replaying conn whose first stream was opened an
// open timeout ago, guarded by a check over carriers.
func newStallReplay(t *testing.T, carriers []*fakeCarrier, streams ...*fakeStream) (*goawayReplayConn, *dialer, *atomic.Int32) {
	t.Helper()
	conn, d := newReplay(t, streams...)
	guard, checks := newFakeGuard(carriers...)
	conn.guard = guard
	conn.openedAt = time.Now().Add(-mux.TCPTimeout)
	return conn, d, checks
}

func TestOpenTimeoutReplaysTLSHandshakeAfterCarrierCheck(t *testing.T) {
	stalled := &fakeCarrier{silent: true}
	healthy := &fakeCarrier{}
	timedOut := &fakeStream{readErr: context.Canceled}
	fresh := &fakeStream{reply: []byte("server hello")}
	conn, d, checks := newStallReplay(t, []*fakeCarrier{stalled, healthy}, timedOut, fresh)
	if _, err := conn.Write(clientHello); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 64)
	n, err := conn.Read(buffer)
	if err != nil || string(buffer[:n]) != "server hello" {
		t.Fatalf("read %q, %v", buffer[:n], err)
	}
	if d.dialed != 2 || !bytes.Equal(fresh.written.Bytes(), clientHello) || !timedOut.closed {
		t.Fatalf("dialed %d, replayed %x, old closed %v", d.dialed, fresh.written.Bytes(), timedOut.closed)
	}
	// The replay waited for the check, which retired the stalled carrier.
	if checks.Load() != 1 || !stalled.retired.Load() || healthy.retired.Load() {
		t.Fatalf("checks %d, stalled retired %v, healthy retired %v", checks.Load(), stalled.retired.Load(), healthy.retired.Load())
	}
}

func TestOpenTimeoutWithApplicationBytesIsReportedNotReplayed(t *testing.T) {
	for _, payload := range [][]byte{
		[]byte("GET / HTTP/1.1\r\n\r\n"),
		append(bytes.Clone(clientHello), tlsRecord(0x17, 9)...),
	} {
		conn, d, checks := newStallReplay(t, nil, &fakeStream{readErr: context.Canceled}, &fakeStream{})
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		_, err := conn.Read(make([]byte, 8))
		if !errors.Is(err, ErrStreamOpenTimeout) || errors.Is(err, context.Canceled) || d.dialed != 1 {
			t.Fatalf("payload %q: %v, dialed %d", payload, err, d.dialed)
		}
		// The carrier is still checked: the stall is not the payload's fault.
		if checks.Load() != 1 {
			t.Fatalf("checks %d", checks.Load())
		}
	}
}

func TestOpenTimeoutReplaysOnceAndOnlyForTheOpenTimer(t *testing.T) {
	// A replayed stream that stalls again is not replayed a second time.
	lost := errors.New("http2: client connection lost")
	conn, d, _ := newStallReplay(t, nil, &fakeStream{readErr: context.Canceled}, &fakeStream{readErr: lost}, &fakeStream{})
	if _, err := conn.Read(make([]byte, 8)); !errors.Is(err, lost) || d.dialed != 2 {
		t.Fatalf("second stall: %v, dialed %d", err, d.dialed)
	}
	// A cancellation before the open timeout is not sing-mux's timer.
	conn, d, checks := newStallReplay(t, nil, &fakeStream{readErr: context.Canceled}, &fakeStream{})
	conn.openedAt = time.Now()
	if _, err := conn.Read(make([]byte, 8)); !errors.Is(err, context.Canceled) || d.dialed != 1 || checks.Load() != 0 {
		t.Fatalf("early cancel: %v, dialed %d, checks %d", err, d.dialed, checks.Load())
	}
	// Without a guard (non-h2mux callers, tests of the GOAWAY path) nothing changes.
	plain, d := newReplay(t, &fakeStream{readErr: context.Canceled}, &fakeStream{})
	plain.openedAt = time.Now().Add(-mux.TCPTimeout)
	if _, err := plain.Read(make([]byte, 8)); !errors.Is(err, context.Canceled) || d.dialed != 1 {
		t.Fatalf("unguarded: %v, dialed %d", err, d.dialed)
	}
}

func TestStreamOfClosedCarrierReplaysTLSHandshake(t *testing.T) {
	lost := errors.New("http2: client connection lost")
	fresh := &fakeStream{reply: []byte("ok")}
	conn, d, checks := newStallReplay(t, nil, &fakeStream{readErr: lost}, fresh)
	conn.openedAt = time.Now()
	if _, err := conn.Write(clientHello); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 8)); err != nil || n != 2 || d.dialed != 2 || checks.Load() != 0 || fresh.written.Len() != len(clientHello) {
		t.Fatalf("read %d, %v, dialed %d, checks %d", n, err, d.dialed, checks.Load())
	}
	conn, d, _ = newStallReplay(t, nil, &fakeStream{readErr: lost}, &fakeStream{})
	if _, err := conn.Write([]byte("SSH-2.0-x\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 8)); !errors.Is(err, lost) || d.dialed != 1 {
		t.Fatalf("non-TLS: %v, dialed %d", err, d.dialed)
	}
}

func TestStalledReplayRetiresTheOriginalFirst(t *testing.T) {
	timedOut := &fakeStream{readErr: context.Canceled}
	conn, _, _ := newStallReplay(t, nil, timedOut)
	var closedBeforeRedial bool
	conn.redial = func() (net.Conn, error) {
		closedBeforeRedial = timedOut.closed
		return nil, errors.New("no carrier")
	}
	if _, err := conn.Write(clientHello); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 8)); !errors.Is(err, ErrStreamOpenTimeout) {
		t.Fatalf("failed replay: %v", err)
	}
	if !closedBeforeRedial || !timedOut.closed {
		t.Fatalf("original closed before redial %v, after %v", closedBeforeRedial, timedOut.closed)
	}
}

func TestStalledReplayOutlivesTheDialContext(t *testing.T) {
	type key struct{}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), key{}, "leaf"))
	guard, _ := newFakeGuard()
	var dials int
	var replayErr error
	var replayValue any
	var replayDeadline bool
	fresh := &fakeStream{reply: []byte("ok")}
	raw, err := dialReplayable(ctx, guard, func(ctx context.Context) (net.Conn, error) {
		dials++
		if dials == 1 {
			return &fakeStream{readErr: context.Canceled}, nil
		}
		replayErr, replayValue = ctx.Err(), ctx.Value(key{})
		_, replayDeadline = ctx.Deadline()
		return fresh, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	conn := raw.(*goawayReplayConn)
	conn.openedAt = time.Now().Add(-mux.TCPTimeout)
	// tier_sticky's dial race cancels the dial context once it hands over.
	cancel()
	if _, err = conn.Write(clientHello); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 8)); err != nil || n != 2 {
		t.Fatalf("read %d, %v", n, err)
	}
	if dials != 2 || replayErr != nil || replayValue != "leaf" || !replayDeadline {
		t.Fatalf("dials %d, replay ctx err %v, value %v, bounded %v", dials, replayErr, replayValue, replayDeadline)
	}
}

func TestStreamClosedDuringTheCheckIsNotAnOpenTimeout(t *testing.T) {
	conn, d, _ := newStallReplay(t, []*fakeCarrier{{silent: true}}, &fakeStream{readErr: context.Canceled}, &fakeStream{})
	if _, err := conn.Write(clientHello); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = conn.Close()
	}()
	start := time.Now()
	_, err := conn.Read(make([]byte, 8))
	if !errors.Is(err, net.ErrClosed) || errors.Is(err, ErrStreamOpenTimeout) || d.dialed != 1 || time.Since(start) > time.Second {
		t.Fatalf("closed during check: %v after %v, dialed %d", err, time.Since(start), d.dialed)
	}
}

func TestFailedWriteReportsTheOpenTimeout(t *testing.T) {
	conn, d, _ := newStallReplay(t, nil, &fakeStream{readErr: context.Canceled, writeErr: io.ErrClosedPipe}, &fakeStream{})
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\n\r\n")); !errors.Is(err, ErrStreamOpenTimeout) || d.dialed != 1 {
		t.Fatalf("write: %v, dialed %d", err, d.dialed)
	}
}

type layoutWithoutStructSessions struct {
	access      sync.Mutex
	connections list.List[*int]
}

type sessionOfUnknownShape struct {
	abstractSession any
	element         *list.Element[*sessionOfUnknownShape]
}

type sessionsWithoutRemove struct{}

func (*sessionsWithoutRemove) Array() []*sessionOfUnknownShape { return nil }

type sessionsWithWrongRemove struct{ sessionsWithoutRemove }

func (*sessionsWithWrongRemove) Remove(*int) *sessionOfUnknownShape { return nil }

type testClientLayout[T any] struct {
	access      sync.Mutex
	connections T
}

type layoutWithUnknownSessions = testClientLayout[list.List[*sessionOfUnknownShape]]

func TestIntrospectionRejectsUnexpectedLayouts(t *testing.T) {
	if _, err := introspectSessions(&layoutWithoutStructSessions{}); !errors.Is(err, errUnexpectedLayout) {
		t.Fatalf("non-struct sessions: %v", err)
	}
	type missingElement struct{ abstractSession any }
	type wrongElement struct {
		abstractSession any
		element         *int
	}
	for _, layout := range []any{
		&testClientLayout[list.List[*missingElement]]{},
		&testClientLayout[list.List[*wrongElement]]{},
		&testClientLayout[sessionsWithoutRemove]{},
		&testClientLayout[sessionsWithWrongRemove]{},
	} {
		if _, err := introspectSessions(layout); !errors.Is(err, errUnexpectedLayout) {
			t.Fatalf("layout %T: %v", layout, err)
		}
	}
	for _, abstract := range []any{
		new(int),
		&struct{ clientConn int }{},
		&struct{ other *http2.ClientConn }{},
	} {
		layout := &layoutWithUnknownSessions{}
		session := &sessionOfUnknownShape{abstractSession: abstract}
		session.element = layout.connections.PushBack(session)
		if _, err := introspectSessions(layout); !errors.Is(err, errUnexpectedLayout) {
			t.Fatalf("session %T: %v", abstract, err)
		}
	}
	// Sessions still dialing are skipped.
	layout := &layoutWithUnknownSessions{}
	layout.connections.PushBack(&sessionOfUnknownShape{})
	if carriers, err := introspectSessions(layout); err != nil || len(carriers) != 0 {
		t.Fatalf("dialing session: %d, %v", len(carriers), err)
	}
	if _, err := introspectSessions(struct{}{}); !errors.Is(err, errUnexpectedLayout) {
		t.Fatalf("non-pointer: %v", err)
	}
}

// stallableConn is a carrier whose downstream can stop while TCP stays up,
// like a relay that stops forwarding the exit's bytes.
type stallableConn struct {
	net.Conn
	stalled   atomic.Bool
	resume    chan struct{}
	closeOnce sync.Once
	closed    chan struct{}
}

func (c *stallableConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.stalled.Load() {
		// The relay holds everything from now on, including what a read
		// already in progress returns.
		select {
		case <-c.closed:
			return 0, net.ErrClosed
		case <-c.resume:
		}
	}
	return n, err
}

func (c *stallableConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (c *stallableConn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

type stallableDialer struct {
	address string
	access  sync.Mutex
	conns   []*stallableConn
}

func (d *stallableDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, err
	}
	stallable := &stallableConn{Conn: conn, closed: make(chan struct{}), resume: make(chan struct{})}
	d.access.Lock()
	d.conns = append(d.conns, stallable)
	d.access.Unlock()
	return stallable, nil
}

func (d *stallableDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func (d *stallableDialer) carriers() []*stallableConn {
	d.access.Lock()
	defer d.access.Unlock()
	return append([]*stallableConn(nil), d.conns...)
}

func echo(t *testing.T, conn net.Conn, message []byte) {
	t.Helper()
	if _, err := conn.Write(message); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(message))
	if _, err := io.ReadFull(conn, reply); err != nil || !bytes.Equal(reply, message) {
		t.Fatalf("echo %x: %x, %v", message, reply, err)
	}
}

func TestH2MuxCarrierIntrospection(t *testing.T) {
	client := newTestClient(t, startServerWithDelay(t, 0))
	conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("echo.example.test:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echo(t, conn, []byte("hello"))
	carriers, err := introspectCarriers(client.Client)
	if err != nil || len(carriers) != 1 {
		t.Fatalf("sing-mux layout changed: %d carriers, %v", len(carriers), err)
	}
	again, err := introspectCarriers(client.Client)
	if err != nil || len(again) != 1 || carriers[0].ID() != again[0].ID() {
		t.Fatalf("carrier identity changed across snapshots: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), carrierPingTimeout)
	defer cancel()
	before, ok := carriers[0].Received()
	if !ok || before == 0 {
		t.Fatalf("carrier progress is not observable: %d, %v", before, ok)
	}
	if err = carriers[0].Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if after, _ := carriers[0].Received(); after <= before {
		t.Fatalf("a PING answer did not advance progress from %d", before)
	}
}

// pacedConn delivers the carrier's downstream slowly, so a PING answer queues
// behind bulk data as it does on a lossy path.
type pacedConn struct{ net.Conn }

func (c *pacedConn) Read(b []byte) (int, error) {
	time.Sleep(10 * time.Millisecond)
	return c.Conn.Read(b[:min(len(b), 16<<10)])
}

type pacedDialer struct{ tcpDialer }

func (d pacedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.tcpDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return &pacedConn{conn}, nil
}

func TestH2MuxBulkDownloadSurvivesMissedPings(t *testing.T) {
	client, err := NewClientWithOptions(pacedDialer{tcpDialer{startServerWithDelay(t, 0)}}, nil, option.OutboundMultiplexOptions{
		Enabled: true, Protocol: "h2mux", MaxConnections: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	client.guard.pingTimeout = 100 * time.Millisecond
	client.guard.confirmGrace = 10 * time.Millisecond
	client.guard.confirmTimeout = 100 * time.Millisecond
	conn, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("echo.example.test:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echo(t, conn, []byte("open"))

	payload := bytes.Repeat([]byte("0123456789abcdef"), 2<<20/16)
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		written <- err
	}()
	// Let the downstream queue fill, then have another stream's stall
	// trigger the check.
	head := make([]byte, 256<<10)
	if _, err = io.ReadFull(conn, head); err != nil {
		t.Fatal(err)
	}
	before := ReadGuardStats()
	<-client.guard.suspect()
	rest, err := io.ReadAll(io.LimitReader(conn, int64(len(payload)-len(head))))
	if err != nil || !bytes.Equal(append(head, rest...), payload) {
		t.Fatalf("download cut after %d of %d bytes: %v", len(head)+len(rest), len(payload), err)
	}
	if err = <-written; err != nil {
		t.Fatal(err)
	}
	after := ReadGuardStats()
	if after.QuarantinedReceiving == before.QuarantinedReceiving || after.KeptReceiving == before.KeptReceiving || after.ForceClosed != before.ForceClosed {
		t.Fatalf("the download was never at risk: stats went from %+v to %+v", before, after)
	}
}

// Observe entry into graceful shutdown without replacing the real PING,
// retirement, or HTTP/2 shutdown behavior.
type observedCarrier struct {
	muxCarrier
	shutdown chan struct{}
}

func (c *observedCarrier) Shutdown(ctx context.Context) error {
	close(c.shutdown)
	return c.muxCarrier.Shutdown(ctx)
}

func TestH2MuxRetiredCarrierSurvivesReplacement(t *testing.T) {
	for _, finish := range []string{"stream", "client"} {
		t.Run(finish, func(t *testing.T) {
			d := &stallableDialer{address: startServerWithDelay(t, 0)}
			client, err := NewClientWithOptions(d, nil, option.OutboundMultiplexOptions{
				Enabled: true, Protocol: "h2mux", MaxConnections: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			ctx := context.Background()
			active, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("echo.example.test:443"))
			if err != nil {
				t.Fatal(err)
			}
			defer active.Close()
			echo(t, active, []byte("before"))
			first := d.carriers()[0]
			carriers := client.guard.carriers()
			if len(carriers) != 1 {
				t.Fatalf("got %d carriers", len(carriers))
			}
			observed := &observedCarrier{muxCarrier: carriers[0], shutdown: make(chan struct{})}
			client.guard.carriers = func() []muxCarrier { return []muxCarrier{observed} }
			client.guard.pingTimeout = 20 * time.Millisecond
			client.guard.confirmGrace = 10 * time.Millisecond
			client.guard.confirmTimeout = 2 * time.Second
			first.stalled.Store(true)
			<-client.guard.suspect()
			if live, err := introspectCarriers(client.Client); err != nil || len(live) != 0 {
				t.Fatalf("retired session still in pool: %d carriers, %v", len(live), err)
			}
			if !carriers[0].State().Closing || !carriers[0].(*h2Carrier).element.IsNil() {
				t.Fatal("retired carrier still reusable or linked to its pool")
			}
			if err := roundTrip(ctx, client.DialContext); err != nil {
				t.Fatalf("replacement: %v", err)
			}
			if len(d.carriers()) != 2 || first.isClosed() {
				t.Fatalf("carriers %d, original closed %v", len(d.carriers()), first.isClosed())
			}
			close(first.resume)
			select {
			case <-observed.shutdown:
			case <-time.After(3 * time.Second):
				t.Fatal("confirmation did not start graceful shutdown")
			}
			echo(t, active, []byte("after"))
			if finish == "client" {
				err = client.Close()
			} else {
				err = active.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-first.closed:
			case <-time.After(2 * time.Second):
				t.Fatal("detached TCP carrier still open")
			}
			if finish == "stream" {
				if err := roundTrip(ctx, client.DialContext); err != nil {
					t.Fatalf("replacement after drain: %v", err)
				}
			}
		})
	}
}

func TestH2MuxResetClosesRetiredCarrierAndAllowsNewDrains(t *testing.T) {
	d := &stallableDialer{address: startServerWithDelay(t, 0)}
	client, err := NewClientWithOptions(d, nil, option.OutboundMultiplexOptions{
		Enabled: true, Protocol: "h2mux", MaxConnections: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	client.guard.pingTimeout = 20 * time.Millisecond
	client.guard.confirmGrace = 10 * time.Millisecond
	client.guard.confirmTimeout = 2 * time.Second
	snapshot := client.guard.carriers
	for cycle := 1; cycle <= 2; cycle++ {
		active, err := client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("echo.example.test:443"))
		if err != nil {
			t.Fatal(err)
		}
		defer active.Close()
		echo(t, active, []byte("before reset"))
		conns := d.carriers()
		carriers := snapshot()
		if len(conns) != cycle || len(carriers) != 1 {
			t.Fatalf("cycle %d: %d TCP connections, %d pooled", cycle, len(conns), len(carriers))
		}
		conn := conns[cycle-1]
		observed := &observedCarrier{muxCarrier: carriers[0], shutdown: make(chan struct{})}
		client.guard.carriers = func() []muxCarrier { return []muxCarrier{observed} }
		conn.stalled.Store(true)
		<-client.guard.suspect()
		if len(snapshot()) != 0 || conn.isClosed() {
			t.Fatalf("cycle %d: active carrier did not detach", cycle)
		}
		close(conn.resume)
		select {
		case <-observed.shutdown:
		case <-time.After(3 * time.Second):
			t.Fatalf("cycle %d: graceful shutdown did not start", cycle)
		}
		echo(t, active, []byte("still active"))
		client.Reset()
		select {
		case <-conn.closed:
		case <-time.After(time.Second):
			t.Fatalf("cycle %d: reset left detached TCP connection open", cycle)
		}
	}
}

func TestH2MuxStalledCarrierIsQuarantinedAndStreamReplayed(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the sing-mux open timeout")
	}
	d := &stallableDialer{address: startServerWithDelay(t, 0)}
	client, err := NewClientWithOptions(d, nil, option.OutboundMultiplexOptions{
		Enabled:        true,
		Protocol:       "h2mux",
		MaxConnections: 2,
		MinStreams:     1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx := context.Background()
	destination := M.ParseSocksaddr("echo.example.test:443")
	open := func() net.Conn {
		conn, err := client.DialContext(ctx, N.NetworkTCP, destination)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	// Keep the real initial PING and replay budget. Shorten only the
	// background confirmation of the permanently stalled carrier.
	client.guard.confirmGrace = 50 * time.Millisecond
	client.guard.confirmTimeout = 100 * time.Millisecond

	// One long-running stream on each of two carriers.
	onStalled := open()
	echo(t, onStalled, []byte("one"))
	onHealthy := open()
	echo(t, onHealthy, []byte("two"))
	carriers := d.carriers()
	if len(carriers) != 2 {
		t.Fatalf("dialed %d carriers", len(carriers))
	}
	carriers[0].stalled.Store(true)

	// Negative control: a bare sing-mux stream on the stalled carrier dies
	// at the open timeout with nothing read.
	bare, err := client.Client.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err = bare.Write([]byte("bare")); err != nil {
		t.Fatal(err)
	}
	if n, err := bare.Read(make([]byte, 4)); err == nil || n != 0 || time.Since(start) < mux.TCPTimeout-openTimeoutSlack {
		t.Fatalf("bare stream read %d, %v after %v", n, err, time.Since(start))
	}
	_ = bare.Close()

	// Equally loaded, sing-mux places the next stream on the first carrier.
	start = time.Now()
	echo(t, open(), clientHello)
	elapsed := time.Since(start)
	if elapsed < mux.TCPTimeout || elapsed > mux.TCPTimeout+carrierCheckTimeout+2*time.Second {
		t.Fatalf("replayed stream answered after %v", elapsed)
	}
	// The stalled carrier is closed in the background.
	for deadline := time.Now().Add(time.Second); !carriers[0].isClosed() && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if !carriers[0].isClosed() || carriers[1].isClosed() {
		t.Fatalf("stalled carrier closed %v, healthy carrier closed %v", carriers[0].isClosed(), carriers[1].isClosed())
	}
	// The healthy carrier's long-running stream survived the check.
	echo(t, onHealthy, []byte("still here"))
	// New streams avoid the closed carrier.
	echo(t, open(), []byte("fresh"))
	if live, err := introspectCarriers(client.Client); err != nil || len(live) == 0 {
		t.Fatalf("%d live carriers, %v", len(live), err)
	}
}
