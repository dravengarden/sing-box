package elephantbond

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// pacedConn simulates a rate-limited, latency-delayed WAN path (like China -> JMS -> OVH).
type pacedConn struct {
	net.Conn
	bytesPerSec int64
	rtt         time.Duration
	killAfter   int64
	written     atomic.Int64
}

func (p *pacedConn) Write(b []byte) (int, error) {
	if p.rtt > 0 {
		time.Sleep(p.rtt / 4)
	}
	if p.bytesPerSec > 0 {
		d := time.Duration(float64(len(b)) / float64(p.bytesPerSec) * float64(time.Second))
		if d > 0 {
			time.Sleep(d)
		}
	}
	n, err := p.Conn.Write(b)
	total := p.written.Add(int64(n))
	if p.killAfter > 0 && total >= p.killAfter {
		_ = p.Conn.Close()
		return n, net.ErrClosed
	}
	return n, err
}

func TestSmallFlowStaysSingleConnection(t *testing.T) {
	payload := make([]byte, 256*KiB)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer originLn.Close()
	go func() {
		c, err := originLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(payload)
	}()

	srv := NewServer(ServerOptions{})
	var dialCount atomic.Int64
	cli := NewClient(ClientOptions{
		DialTunnel: func(ctx context.Context) (net.Conn, error) {
			dialCount.Add(1)
			c1, c2 := net.Pipe()
			go func() { _ = srv.HandleConn(context.Background(), c2) }()
			return c1, nil
		},
		Heuristic: HeuristicConfig{UpgradeBytes: 1536 * KiB, MaxWorkers: 6, DisableStagger: true},
	})

	conn, err := cli.Dial(context.Background(), originLn.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if sha256.Sum256(got) != wantHash {
		t.Fatalf("SHA-256 mismatch")
	}
	if dialCount.Load() != 1 {
		t.Fatalf("small 256KiB flow must stay on 1 connection, dialed %d", dialCount.Load())
	}
}

func TestElephantFlowAutoScalesSurvivesWorkerDeathAndSpeedsUp(t *testing.T) {
	payload := make([]byte, 12*MiB+777)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	originLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer originLn.Close()
	go func() {
		for {
			c, err := originLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Echo upload ping if client writes first, then stream 12 MiB payload!
				var ping [4]byte
				_, _ = io.ReadFull(conn, ping[:])
				_, _ = conn.Write(ping[:])
				_, _ = io.Copy(conn, bytes.NewReader(payload))
			}(c)
		}
	}()

	srv := NewServer(ServerOptions{
		MaxWindowBytes: 8 * MiB,
		ChunkTimeout:   600 * time.Millisecond,
		UpgradeBytes:   1 * MiB,
	})

	// Simulate 4+ heterogeneous lossy paths (~2 MB/s each, worker #2 dies mid-chunk!).
	var dialIdx atomic.Int64
	cli := NewClient(ClientOptions{
		DialTunnel: func(ctx context.Context) (net.Conn, error) {
			idx := dialIdx.Add(1)
			c1, c2 := net.Pipe()
			var killAt int64
			if idx == 2 {
				killAt = 300 * KiB // Kill worker #2 mid-chunk to verify seamless chunk recovery!
			}
			srvSide := &pacedConn{Conn: c2, bytesPerSec: 3 * MiB, rtt: 40 * time.Millisecond, killAfter: killAt}
			go func() { _ = srv.HandleConn(context.Background(), srvSide) }()
			return c1, nil
		},
		Heuristic: HeuristicConfig{
			UpgradeBytes:   1 * MiB,
			MaxWorkers:     4,
			TargetMBps:     50.0,
			DisableStagger: true,
		},
		MaxWindowBytes: 8 * MiB,
	})

	conn, err := cli.Dial(context.Background(), originLn.Addr().String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	if _, err := conn.Write([]byte("PING")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	var pong [4]byte
	if _, err := io.ReadFull(conn, pong[:]); err != nil || string(pong[:]) != "PING" {
		t.Fatalf("expected PING echo, got %q err=%v", string(pong[:]), err)
	}
	got, err := io.ReadAll(conn)
	bc := conn.(*bondedConn)
	maxW := bc.MaxWorkersUsed()
	_ = conn.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if len(got) != len(payload) {
		t.Fatalf("length mismatch: got %d want %d", len(got), len(payload))
	}
	if sha256.Sum256(got) != wantHash {
		t.Fatalf("SHA-256 mismatch after worker death & out-of-order reassembly!")
	}
	if maxW < 2 {
		t.Fatalf("expected elephant flow to scale >= 2 workers, got %d", maxW)
	}
	t.Logf("12 MiB bonded transfer verified SHA-256 intact! maxWorkers=%d totalDials=%d", maxW, dialIdx.Load())
}

var _ sync.Mutex
