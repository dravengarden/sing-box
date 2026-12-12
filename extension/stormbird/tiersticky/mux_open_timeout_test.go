package tiersticky

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/mux"
	N "github.com/sagernet/sing/common/network"
)

// failingConn is a leaf stream whose reads return reply, then err.
type failingConn struct {
	net.Conn
	reply []byte
	err   error
}

func (c *failingConn) Read(b []byte) (int, error) {
	if len(c.reply) > 0 {
		n := copy(b, c.reply)
		c.reply = c.reply[n:]
		return n, nil
	}
	return 0, c.err
}

func (c *failingConn) Close() error { return nil }

func TestMuxOpenTimeoutWithNothingReadIsALeafFailureSignal(t *testing.T) {
	a := newFakeOutbound("ovh-s3-a")
	b := newFakeOutbound("ovh-s3-b")
	g, cleanup := buildTestGroup(t, []*fakeOutbound{a, b}, Options{
		Outbounds: []string{"ovh-s3-a", "ovh-s3-b"},
		Failover:  FailoverOptions{FailureLimit: 2, PassiveConfirmHosts: 2},
	})
	defer cleanup()
	probed := make(chan struct{}, 4)
	g.probeFn = func(_ context.Context, _ string, _ N.Dialer) (time.Duration, error) {
		probed <- struct{}{}
		return 0, errors.New("probe stalled")
	}
	g.mu.RLock()
	leafA, leafB := g.leaves["ovh-s3-a"], g.leaves["ovh-s3-b"]
	g.mu.RUnlock()

	timeout := fmt.Errorf("open: %w", mux.ErrStreamOpenTimeout)
	read := func(leaf *leafState, destHost string, conn *failingConn) *observedLeafConn {
		observed := newObservedLeafConn(g, leaf, N.NetworkTCP, destHost, conn, time.Millisecond, false, false)
		buffer := make([]byte, 8)
		for {
			if _, err := observed.Read(buffer); err != nil {
				return observed
			}
		}
	}

	// sing-mux's own cancellation stays a local close, as before.
	if stage, _ := read(leafA, "a.example", &failingConn{err: context.Canceled}).errStage.Load().(string); stage != "" {
		t.Fatalf("cancelled stream recorded stage %q", stage)
	}
	// A stream that answered before failing is an ordinary post-write error.
	if stage, _ := read(leafB, "b.example", &failingConn{reply: []byte("x"), err: timeout}).errStage.Load().(string); stage != "post_write" {
		t.Fatalf("answered stream recorded stage %q", stage)
	}
	if stage, _ := read(leafA, "c.example", &failingConn{err: timeout}).errStage.Load().(string); stage != "mux_open_timeout" {
		t.Fatalf("open timeout recorded stage %q", stage)
	}
	// Open timeouts across destinations confirm the leaf with a probe whose
	// failure feeds its consecutive failures.
	read(leafA, "d.example", &failingConn{err: timeout})
	select {
	case <-probed:
	case <-time.After(2 * time.Second):
		t.Fatal("open timeouts across destinations did not trigger a confirmation probe")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		snapshot := g.Snapshot()
		if snapshot.Leaves[0].Tag != "ovh-s3-a" {
			t.Fatalf("leaf order %s", snapshot.Leaves[0].Tag)
		}
		if snapshot.Leaves[0].ConsecutiveFailures == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("consecutive failures %d", snapshot.Leaves[0].ConsecutiveFailures)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
