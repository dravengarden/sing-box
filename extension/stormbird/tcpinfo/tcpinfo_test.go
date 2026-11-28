package tcpinfo

import (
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
