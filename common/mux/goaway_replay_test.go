package mux

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// The exact transport sentinel texts from golang.org/x/net/http2.
var (
	errGoaway   = errors.New("http2: Transport received Server's graceful shutdown GOAWAY")
	errUnusable = errors.New("http2: client conn not usable")
)

// fakeStream is one h2mux stream: it records writes and fails its reads (and,
// optionally, writes after the first) with a fixed error, or returns reply.
type fakeStream struct {
	mu          sync.Mutex
	written     bytes.Buffer
	readErr     error
	writeErr    error
	reply       []byte
	closed      bool
	closedWrite bool
	deadline    time.Time
}

func (s *fakeStream) Read(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readErr != nil {
		return 0, s.readErr
	}
	if len(b) == 0 {
		return 0, nil
	}
	if len(s.reply) == 0 {
		return 0, io.EOF
	}
	n := copy(b, s.reply)
	s.reply = s.reply[n:]
	return n, nil
}

func (s *fakeStream) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return 0, io.ErrClosedPipe
	}
	return s.written.Write(b)
}

func (s *fakeStream) Close() error                       { s.closed = true; return nil }
func (s *fakeStream) CloseWrite() error                  { s.closedWrite = true; return nil }
func (s *fakeStream) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (s *fakeStream) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (s *fakeStream) SetDeadline(t time.Time) error      { s.deadline = t; return nil }
func (s *fakeStream) SetReadDeadline(t time.Time) error  { s.deadline = t; return nil }
func (s *fakeStream) SetWriteDeadline(t time.Time) error { return nil }

type dialer struct {
	streams []*fakeStream
	dialed  int
}

func (d *dialer) next() (net.Conn, error) {
	if d.dialed >= len(d.streams) {
		return nil, errors.New("no more streams")
	}
	stream := d.streams[d.dialed]
	d.dialed++
	return stream, nil
}

func newReplay(t *testing.T, streams ...*fakeStream) (*goawayReplayConn, *dialer) {
	t.Helper()
	d := &dialer{streams: streams}
	first, err := d.next()
	if err != nil {
		t.Fatal(err)
	}
	return newGoawayReplayConn(first, d.next), d
}

func TestGoawayRefusedStreamReplaysWrittenBytes(t *testing.T) {
	refused := &fakeStream{readErr: errGoaway}
	fresh := &fakeStream{reply: []byte("response")}
	conn, d := newReplay(t, refused, fresh)
	if _, err := conn.Write([]byte("client hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte(" more")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 64)
	n, err := conn.Read(buffer)
	if err != nil || string(buffer[:n]) != "response" {
		t.Fatalf("read %q, %v", buffer[:n], err)
	}
	if d.dialed != 2 || fresh.written.String() != "client hello more" || !refused.closed {
		t.Fatalf("dialed %d, replayed %q, old closed %v", d.dialed, fresh.written.String(), refused.closed)
	}
	// After a response the stream no longer buffers.
	if _, err = conn.Write([]byte("after")); err != nil || conn.pending != nil {
		t.Fatalf("pending after response: %q, %v", conn.pending, err)
	}
}

func TestUnusableConnRefusalIsReplayedToo(t *testing.T) {
	conn, d := newReplay(t, &fakeStream{readErr: errUnusable}, &fakeStream{reply: []byte("ok")})
	buffer := make([]byte, 8)
	if n, err := conn.Read(buffer); err != nil || string(buffer[:n]) != "ok" || d.dialed != 2 {
		t.Fatalf("read %q, %v, dialed %d", buffer[:n], err, d.dialed)
	}
}

func TestFailedWriteOnRefusedStreamIsReplayed(t *testing.T) {
	refused := &fakeStream{readErr: errGoaway, writeErr: io.ErrClosedPipe}
	fresh := &fakeStream{reply: []byte("ok")}
	conn, _ := newReplay(t, refused, fresh)
	if n, err := conn.Write([]byte("payload")); err != nil || n != len("payload") {
		t.Fatalf("write %d, %v", n, err)
	}
	if fresh.written.String() != "payload" {
		t.Fatalf("replayed %q", fresh.written.String())
	}
}

func TestOtherErrorsAndLateRefusalsAreNotReplayed(t *testing.T) {
	reset := errors.New("connection reset by peer")
	conn, d := newReplay(t, &fakeStream{readErr: reset}, &fakeStream{})
	if _, err := conn.Read(make([]byte, 8)); !errors.Is(err, reset) || d.dialed != 1 {
		t.Fatalf("other error: %v, dialed %d", err, d.dialed)
	}
	// A refusal after response bytes means the server processed the stream.
	answered := &fakeStream{reply: []byte("x")}
	conn, d = newReplay(t, answered, &fakeStream{})
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	answered.readErr = errGoaway
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, errGoaway) || d.dialed != 1 {
		t.Fatalf("late refusal: %v, dialed %d", err, d.dialed)
	}
}

func TestReplayStopsPastTheLimitAndAttemptBudget(t *testing.T) {
	conn, d := newReplay(t, &fakeStream{readErr: errGoaway}, &fakeStream{})
	if _, err := conn.Write(make([]byte, goawayReplayLimit+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, errGoaway) || d.dialed != 1 {
		t.Fatalf("over limit: %v, dialed %d", err, d.dialed)
	}
	streams := []*fakeStream{{readErr: errGoaway}}
	for range goawayReplayAttempts {
		streams = append(streams, &fakeStream{readErr: errGoaway})
	}
	conn, d = newReplay(t, streams...)
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, errGoaway) || d.dialed != goawayReplayAttempts+1 {
		t.Fatalf("attempt budget: %v, dialed %d", err, d.dialed)
	}
}

func TestReplacementKeepsHalfCloseAndDeadlines(t *testing.T) {
	fresh := &fakeStream{reply: []byte("ok")}
	conn, _ := newReplay(t, &fakeStream{readErr: errGoaway}, fresh)
	deadline := time.Now().Add(time.Minute)
	if err := conn.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("req")); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	if !fresh.closedWrite || !fresh.deadline.Equal(deadline) || fresh.written.String() != "req" {
		t.Fatalf("closeWrite %v, deadline %v, written %q", fresh.closedWrite, fresh.deadline, fresh.written.String())
	}
}

func TestClosedConnIsNotReplaced(t *testing.T) {
	conn, d := newReplay(t, &fakeStream{readErr: errGoaway}, &fakeStream{})
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, errGoaway) || d.dialed != 1 {
		t.Fatalf("closed: %v, dialed %d", err, d.dialed)
	}
}
