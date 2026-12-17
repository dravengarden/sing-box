package tcpinfo

import (
	"context"
	"io"
	"net"
	"runtime"
	"testing"
)

type wrappedConn struct {
	net.Conn
}

func (w wrappedConn) Upstream() any { return w.Conn }

func TestReadLoopbackTCPInfo(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()
	server := <-accepted
	if server != nil {
		defer server.Close()
	}

	wrapped := wrappedConn{Conn: wrappedConn{Conn: client}}
	snap := Read(wrapped)
	if runtime.GOOS == "linux" {
		if !snap.Valid {
			t.Fatalf("expected valid TCP_INFO snapshot on linux")
		}
		if snap.SndCwnd == 0 {
			t.Fatalf("expected non-zero snd_cwnd on established loopback TCP")
		}
	}
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	if Read(p1).Valid {
		t.Fatalf("expected invalid TCP_INFO snapshot on net.Pipe")
	}
}

type netConnWrap struct {
	net.Conn
}

func (w netConnWrap) NetConn() net.Conn { return w.Conn }

func TestCarrierPoolTracksNetConnAndCleansUpOnClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	srv := <-accepted
	defer srv.Close()

	pool := NewCarrierPool()
	wrapped := pool.Track(netConnWrap{Conn: raw})
	if got := pool.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount=%d want 1", got)
	}
	snap, count := pool.Sample()
	if count != 1 {
		t.Fatalf("Sample count=%d want 1", count)
	}
	// On Linux loopback TCP_INFO is valid; on unsupported platforms Valid may be false.
	_ = snap

	if err := wrapped.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := pool.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount after close=%d want 0", got)
	}
}

type opaqueConn struct {
	net.Conn
}

func TestCarrierPoolContextSinkThroughOpaqueWrapper(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	pool := NewCarrierPool()
	ctx := ContextWithCarrierPool(context.Background(), pool)
	if got := CarrierPoolFromContext(ctx); got != pool {
		t.Fatalf("CarrierPoolFromContext mismatch")
	}

	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	srv := <-accepted
	defer srv.Close()

	// Simulate DefaultDialer.trackConn registering raw *net.TCPConn via context.
	tracked := CarrierPoolFromContext(ctx).Track(raw)
	// Simulate Shadowsocks earlyConn opaque wrapper without Upstream()/NetConn().
	opaque := opaqueConn{Conn: tracked}
	// Outer fallback Track must be a safe no-op on opaque wrappers and preserve entry.
	outer := pool.Track(opaque)

	if got := pool.ActiveCount(); got != 1 {
		t.Fatalf("ActiveCount=%d want 1", got)
	}
	snap, count := pool.Sample()
	if count != 1 {
		t.Fatalf("Sample count=%d want 1", count)
	}
	if runtime.GOOS == "linux" && !snap.Valid {
		t.Fatalf("expected valid TCP_INFO on linux loopback carrier")
	}

	// Idempotent Track on already-tracked transparent wrapper must not double-wrap.
	dedup := pool.Track(tracked)
	if dedup != tracked {
		t.Fatalf("expected Track to skip re-wrapping already tracked carrier")
	}

	if err := outer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := pool.ActiveCount(); got != 0 {
		t.Fatalf("ActiveCount after close=%d want 0", got)
	}
}

func TestCarrierPoolTotalsSurviveCarrierClose(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("TCP_INFO counters are read on Linux only")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(conn, conn); _ = conn.Close() }()
		}
	}()
	pool := NewCarrierPool()
	exchange := func() net.Conn {
		t.Helper()
		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn := pool.Track(raw)
		message := make([]byte, 1000)
		if _, err = conn.Write(message); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(conn, message); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	first := exchange()
	if got := pool.Totals(); got.BytesReceived != 1000 || got.Carriers != 1 || got.DataSegsOut == 0 || got.SegsIn == 0 || got.MedianRTT <= 0 {
		t.Fatalf("one open carrier: %+v", got)
	}
	// Repeated reads must not count the same traffic twice.
	if got := pool.Totals(); got.BytesReceived != 1000 {
		t.Fatalf("second read: %+v", got)
	}
	second := exchange()
	_ = first.Close()
	_ = second.Close()
	// The second carrier was never sampled while open.
	if got := pool.Totals(); got.BytesReceived != 2000 || got.Carriers != 0 {
		t.Fatalf("closed carriers: %+v", got)
	}
}
