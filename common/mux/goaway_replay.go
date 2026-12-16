package mux

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-mux"
)

// An h2mux server closes a session that has been idle for its idle timeout
// with a graceful GOAWAY. A stream the client opens on that session while the
// GOAWAY is in flight is refused before the server processes it, and sing-mux
// reports the refusal only on the stream's first read, after its own open
// retry has passed. The server never saw such a stream, so replaying the bytes
// written before any response on a fresh stream is safe.
const (
	// Bytes written before the first response byte that may be replayed.
	goawayReplayLimit = 64 << 10
	// Fresh streams opened for one connection before giving up.
	goawayReplayAttempts = 2
	// Bound on waiting for a failed write's stream to report its cause.
	goawayClassifyTimeout = 2 * time.Second
)

// unprocessedStreamError reports an x/net/http2 transport refusal of a stream
// the server never processed. The transport's sentinel errors are unexported,
// so they are matched by their stable text.
func unprocessedStreamError(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return strings.Contains(text, "http2: Transport received Server's graceful shutdown GOAWAY") ||
		strings.Contains(text, "http2: client conn not usable")
}

var errReplayUnavailable = errors.New("h2mux stream replay unavailable")

// goawayReplayConn is a TCP stream over h2mux that, until its first response
// byte, retains what it wrote and moves to a fresh stream when the server
// refused the original one unprocessed. After a response byte, past the replay
// limit, or for any other error it behaves exactly like the stream it wraps.
//
// It deliberately exposes no upstream: copying helpers must not bypass it and
// write to an inner stream it may still replace.
type goawayReplayConn struct {
	redial func() (net.Conn, error)
	// Checks carriers after a stalled open; nil disables stall replay.
	guard *carrierGuard

	access     sync.Mutex
	conn       net.Conn
	generation int
	pending    []byte
	overflow   bool
	responded  bool
	closeWrite bool
	closed     bool
	// Closed with closed, to wake a stream waiting on a carrier check.
	done      chan struct{}
	closeOnce sync.Once
	attempts  int
	// Replays after a stalled open (stallReplayAttempts).
	stallReplays int
	// When the current stream was opened, to attribute sing-mux's open timer.
	openedAt time.Time
	// Deadlines are reapplied to a replacement stream.
	readDeadline  time.Time
	writeDeadline time.Time
}

func newGoawayReplayConn(conn net.Conn, redial func() (net.Conn, error)) *goawayReplayConn {
	return &goawayReplayConn{conn: conn, redial: redial, openedAt: time.Now(), done: make(chan struct{})}
}

func (c *goawayReplayConn) current() (net.Conn, int) {
	c.access.Lock()
	defer c.access.Unlock()
	return c.conn, c.generation
}

// replace swaps in a fresh stream for generation gen and replays the pending
// bytes. A concurrent replacement of the same generation counts as success.
// A stream the server may have processed (stalled) is replaced only when its
// pending bytes cannot repeat effects at the destination. The original stream
// is closed before the replacement is dialed, so it can never deliver
// anything alongside the replay, even when the replacement fails.
func (c *goawayReplayConn) replace(gen int, stalled bool) error {
	c.access.Lock()
	defer c.access.Unlock()
	if gen != c.generation {
		return nil
	}
	if c.closed || c.responded || c.overflow || c.attempts >= goawayReplayAttempts {
		return errReplayUnavailable
	}
	if stalled && (c.guard == nil || c.stallReplays >= stallReplayAttempts || !tlsHandshakeOnly(c.pending)) {
		return errReplayUnavailable
	}
	c.attempts++
	if stalled {
		c.stallReplays++
		guardStats.replays.Add(1)
		c.guard.logger.Info("replaying stalled mux stream on a fresh stream (", len(c.pending), " pre-response bytes, TLS handshake only)")
	}
	_ = c.conn.Close()
	fresh, err := c.redial()
	if err != nil {
		return err
	}
	if len(c.pending) > 0 {
		if _, err = fresh.Write(c.pending); err != nil {
			_ = fresh.Close()
			return err
		}
	}
	if c.closeWrite {
		if closer, ok := fresh.(interface{ CloseWrite() error }); ok {
			if err = closer.CloseWrite(); err != nil {
				_ = fresh.Close()
				return err
			}
		}
	}
	_ = fresh.SetReadDeadline(c.readDeadline)
	_ = fresh.SetWriteDeadline(c.writeDeadline)
	c.conn = fresh
	c.generation++
	c.openedAt = time.Now()
	return nil
}

func (c *goawayReplayConn) Read(b []byte) (int, error) {
	for {
		conn, gen := c.current()
		n, err := conn.Read(b)
		if n > 0 {
			c.access.Lock()
			if gen == c.generation {
				c.responded = true
				c.pending = nil
			}
			c.access.Unlock()
			return n, err
		}
		if retry, err := c.recover(gen, err); !retry {
			return n, err
		}
	}
}

// recover decides whether stream generation gen, which failed with err before
// any response byte, moves to a fresh stream; otherwise it returns the error
// to report.
func (c *goawayReplayConn) recover(gen int, err error) (bool, error) {
	if err == nil {
		return false, nil
	}
	if unprocessedStreamError(err) {
		return c.replace(gen, false) == nil, err
	}
	c.access.Lock()
	guard, responded, closed, elapsed := c.guard, c.responded, c.closed, time.Since(c.openedAt)
	replaced := gen != c.generation
	c.access.Unlock()
	if replaced {
		// A concurrent failure already moved to a fresh stream.
		return true, nil
	}
	if guard == nil || responded || closed {
		return false, err
	}
	timedOut := openTimedOut(err, elapsed)
	if !timedOut && !carrierLost(err) {
		return false, err
	}
	if timedOut {
		guardStats.openTimeouts.Add(1)
		guard.logger.Info("mux stream got no response within ", mux.TCPTimeout, ", checking carriers")
		// Replay only once a stalled carrier is retired, so the fresh stream
		// lands on one that answered.
		select {
		case <-guard.suspect():
		case <-c.done:
			// Abandoned locally: not a failure of the leaf.
			return false, net.ErrClosed
		}
	}
	if c.replace(gen, true) == nil {
		return true, nil
	}
	c.access.Lock()
	closed = c.closed
	c.access.Unlock()
	if closed {
		// Abandoned locally: not a failure of the leaf.
		return false, net.ErrClosed
	}
	if timedOut {
		return false, &openTimeoutError{cause: err}
	}
	return false, err
}

func (c *goawayReplayConn) Write(b []byte) (int, error) {
	{
		c.access.Lock()
		conn, gen := c.conn, c.generation
		if !c.responded && !c.overflow {
			if len(c.pending)+len(b) <= goawayReplayLimit {
				// Recorded before writing: a replacement racing this write
				// replays these bytes, so they reach the fresh stream once.
				c.pending = append(c.pending, b...)
			} else {
				c.overflow = true
				c.pending = nil
			}
		}
		c.access.Unlock()
		n, err := conn.Write(b)
		if err == nil {
			return n, nil
		}
		c.access.Lock()
		replaced := gen != c.generation
		replayable := !c.responded && !c.overflow
		c.access.Unlock()
		if replaced && replayable {
			// The bytes were recorded before the replacement copied them.
			return len(b), nil
		}
		if !replayable {
			return n, err
		}
		if retry, cause := c.recover(gen, c.setupError(conn)); !retry {
			if errors.Is(cause, ErrStreamOpenTimeout) {
				return n, cause
			}
			return n, err
		}
		// The replacement replayed b with the other pending bytes.
		return len(b), nil
	}
}

// setupError asks a stream whose write failed why it failed. A zero-length
// read returns the stream's setup error once its request has finished, which
// a failed body write implies; the wait stays bounded.
func (c *goawayReplayConn) setupError(conn net.Conn) error {
	result := make(chan error, 1)
	go func() {
		_, err := conn.Read(nil)
		result <- err
	}()
	select {
	case err := <-result:
		return err
	case <-time.After(goawayClassifyTimeout):
		return nil
	}
}

func (c *goawayReplayConn) CloseWrite() error {
	c.access.Lock()
	c.closeWrite = true
	conn := c.conn
	c.access.Unlock()
	if closer, ok := conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return nil
}

func (c *goawayReplayConn) Close() error {
	// Publish the closed state before waking a recovery waiting on done, so
	// it never replays or reports a timeout for a locally abandoned stream.
	c.access.Lock()
	c.closed = true
	c.pending = nil
	conn := c.conn
	c.closeOnce.Do(func() { close(c.done) })
	c.access.Unlock()
	return conn.Close()
}

func (c *goawayReplayConn) LocalAddr() net.Addr {
	conn, _ := c.current()
	return conn.LocalAddr()
}

func (c *goawayReplayConn) RemoteAddr() net.Addr {
	conn, _ := c.current()
	return conn.RemoteAddr()
}

func (c *goawayReplayConn) SetDeadline(t time.Time) error {
	c.access.Lock()
	c.readDeadline, c.writeDeadline = t, t
	conn := c.conn
	c.access.Unlock()
	return conn.SetDeadline(t)
}

func (c *goawayReplayConn) SetReadDeadline(t time.Time) error {
	c.access.Lock()
	c.readDeadline = t
	conn := c.conn
	c.access.Unlock()
	return conn.SetReadDeadline(t)
}

func (c *goawayReplayConn) SetWriteDeadline(t time.Time) error {
	c.access.Lock()
	c.writeDeadline = t
	conn := c.conn
	c.access.Unlock()
	return conn.SetWriteDeadline(t)
}

// dialReplayable opens an h2mux TCP stream that survives a GOAWAY refusal
// and, with a guard, a stalled carrier.
func dialReplayable(ctx context.Context, guard *carrierGuard, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	// Replacements outlive the original dial's cancellation (tier_sticky's
	// dial race cancels it once the stream is handed over) but keep its
	// values, under their own bound.
	replayCtx := context.WithoutCancel(ctx)
	replayConn := newGoawayReplayConn(conn, func() (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(replayCtx, replayDialTimeout)
		defer cancel()
		return dial(dialCtx)
	})
	replayConn.guard = guard
	return replayConn, nil
}
