package mux

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing/common/logger"

	"golang.org/x/net/http2"
)

// A carrier whose path stops forwarding one direction while TCP stays up
// (a relay that stops reading from the exit) head-of-line blocks every h2mux
// stream on it: each gets no response headers within sing-mux's open timeout
// (mux.TCPTimeout) and fails with zero bytes. sing-mux keeps placing new
// streams there, because the failed streams release quickly and leave it the
// least loaded carrier, and h2 only notices after its 30 s read-idle PING.
//
// After such a timeout the client PINGs every h2mux carrier, closes the ones
// that do not answer (sing-mux then drops them and dials replacements) and
// holds new streams until the check settles. A stream whose pre-response
// bytes cannot cause effects at the destination is replayed once on a fresh
// stream after the check, so it lands on a carrier that answered.
const (
	// Bound on a carrier's PING acknowledgement after a stream open timed
	// out. A healthy carrier answers within one round trip (well under a
	// second across the relay, even behind queued data); a carrier that
	// cannot return a control frame this fast also misses sing-mux's 5 s open
	// timeout for every new stream, so it is not worth keeping. It is also
	// how long new streams may wait while a check is running.
	carrierPingTimeout = 3 * time.Second
	// Replays after a stalled stream, within goawayReplayAttempts.
	stallReplayAttempts = 1
	// Slack under mux.TCPTimeout for attributing a cancellation to the open
	// timer: the wrapper starts its clock just after sing-mux starts its own.
	openTimeoutSlack = time.Second
)

// ErrStreamOpenTimeout reports an h2mux TCP stream that got no response within
// sing-mux's open timeout and was not recovered by a replay.
var ErrStreamOpenTimeout = errors.New("h2mux stream got no response within the open timeout")

type openTimeoutError struct{ cause error }

func (e *openTimeoutError) Error() string {
	return ErrStreamOpenTimeout.Error() + ": " + e.cause.Error()
}

// Is matches ErrStreamOpenTimeout only: the cause is sing-mux's own context
// cancellation, which callers treat as a local close and would ignore.
func (e *openTimeoutError) Is(target error) bool { return target == ErrStreamOpenTimeout }

// openTimedOut reports sing-mux's open timer cancelling a stream that got no
// response. The stream's request context is cancelled only by that timer or by
// closing the stream, which the replaying wrapper rules out separately.
func openTimedOut(err error, elapsed time.Duration) bool {
	if err == nil || elapsed < mux.TCPTimeout-openTimeoutSlack {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	text := err.Error()
	return strings.Contains(text, "context canceled") || strings.Contains(text, "request canceled")
}

// carrierLost reports a stream failed by its carrier's h2 connection dying.
func carrierLost(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return strings.Contains(text, "http2: client connection lost") ||
		strings.Contains(text, "http2: client conn is closed")
}

// TLS record content types (RFC 8446 section 5.1).
const (
	tlsRecordChangeCipherSpec = 0x14
	tlsRecordHandshake        = 0x16
	tlsRecordHeaderLen        = 5
	tlsRecordMaxLen           = 1<<14 + 2048
)

// tlsHandshakeOnly reports whether pre-response bytes are safe to send to the
// destination twice: nothing at all, or a TLS client's first flight made only
// of handshake records (and the compatibility ChangeCipherSpec), whole or
// truncated. Application data, including TLS 1.3 0-RTT early data, alerts and
// any non-TLS protocol are not, since a replay could repeat their effects.
func tlsHandshakeOnly(b []byte) bool {
	for first := true; len(b) > 0; first = false {
		contentType := b[0]
		if contentType != tlsRecordHandshake && (first || contentType != tlsRecordChangeCipherSpec) {
			return false
		}
		if len(b) > 1 && b[1] != 3 {
			return false
		}
		if len(b) < tlsRecordHeaderLen {
			return true
		}
		length := int(b[3])<<8 | int(b[4])
		if length == 0 || length > tlsRecordMaxLen {
			return false
		}
		if len(b) < tlsRecordHeaderLen+length {
			return true
		}
		b = b[tlsRecordHeaderLen+length:]
	}
	return true
}

// muxCarrier is the part of an h2mux carrier's *http2.ClientConn the guard uses.
type muxCarrier interface {
	Ping(ctx context.Context) error
	State() http2.ClientConnState
	Close() error
}

// carrierGuard checks h2mux carriers after a stream open timed out.
type carrierGuard struct {
	logger   logger.Logger
	carriers func() []muxCarrier

	access sync.Mutex
	check  chan struct{}
}

func newCarrierGuard(client *mux.Client, outboundLogger logger.Logger) *carrierGuard {
	if outboundLogger == nil {
		outboundLogger = logger.NOP()
	}
	guard := &carrierGuard{logger: outboundLogger}
	guard.carriers = func() []muxCarrier { return h2muxCarriers(client, guard.logger) }
	return guard
}

// suspect starts a carrier check, or joins the running one, and returns a
// channel closed when it has settled.
func (g *carrierGuard) suspect() <-chan struct{} {
	g.access.Lock()
	defer g.access.Unlock()
	if g.check == nil {
		g.check = make(chan struct{})
		go g.run(g.check)
	}
	return g.check
}

// wait holds a new stream while a check runs, so it is not placed on a
// carrier about to be closed.
func (g *carrierGuard) wait(ctx context.Context) error {
	g.access.Lock()
	check := g.check
	g.access.Unlock()
	if check == nil {
		return nil
	}
	select {
	case <-check:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *carrierGuard) run(done chan struct{}) {
	defer func() {
		g.access.Lock()
		g.check = nil
		g.access.Unlock()
		close(done)
	}()
	var group sync.WaitGroup
	for _, carrier := range g.carriers() {
		state := carrier.State()
		if state.Closed || state.Closing {
			continue
		}
		group.Add(1)
		go func() {
			defer group.Done()
			ctx, cancel := context.WithTimeout(context.Background(), carrierPingTimeout)
			start := time.Now()
			err := carrier.Ping(ctx)
			cancel()
			if err == nil {
				g.logger.Debug("mux carrier answered PING in ", time.Since(start).Round(time.Millisecond), " with ", state.StreamsActive, " streams")
				return
			}
			if carrier.State().Closed {
				return
			}
			g.logger.Warn("mux carrier quarantined: no PING answer within ", carrierPingTimeout, " (", err, "), closing it with ", state.StreamsActive, " streams")
			_ = carrier.Close()
		}()
	}
	group.Wait()
}

// sing-mux keeps its carriers' h2 client connections unexported. The guard
// reaches them by reflection over the pinned layout below; if an upgrade
// changes it, the guard finds no carriers (and says so once) and replay still
// works, only without quarantine. TestH2MuxCarrierIntrospection pins the
// layout.
//
//	mux.Client{access sync.Mutex; connections list.List[*clientSession]}
//	clientSession{abstractSession}
//	h2MuxClientSession{clientConn *http2.ClientConn}
var introspectionFailure sync.Once

func h2muxCarriers(client *mux.Client, outboundLogger logger.Logger) []muxCarrier {
	carriers, err := introspectCarriers(client)
	if err != nil {
		introspectionFailure.Do(func() {
			outboundLogger.Warn("mux carrier quarantine unavailable: ", err)
		})
		return nil
	}
	return carriers
}

var errUnexpectedLayout = errors.New("unexpected sing-mux client layout")

func introspectCarriers(client *mux.Client) ([]muxCarrier, error) {
	if client == nil {
		return nil, nil
	}
	value := reflect.ValueOf(client).Elem()
	accessField := value.FieldByName("access")
	connectionsField := value.FieldByName("connections")
	if !accessField.IsValid() || accessField.Type() != reflect.TypeFor[sync.Mutex]() || !connectionsField.IsValid() {
		return nil, errUnexpectedLayout
	}
	array := exposed(connectionsField).Addr().MethodByName("Array")
	if !array.IsValid() || array.Type().NumIn() != 0 || array.Type().NumOut() != 1 || array.Type().Out(0).Kind() != reflect.Slice {
		return nil, errUnexpectedLayout
	}
	access := (*sync.Mutex)(unsafe.Pointer(accessField.UnsafeAddr()))
	access.Lock()
	defer access.Unlock()
	sessions := array.Call(nil)[0]
	var carriers []muxCarrier
	for i := range sessions.Len() {
		session := sessions.Index(i)
		if session.Kind() != reflect.Pointer || session.IsNil() {
			return nil, errUnexpectedLayout
		}
		abstract := session.Elem().FieldByName("abstractSession")
		if !abstract.IsValid() || abstract.Kind() != reflect.Interface {
			return nil, errUnexpectedLayout
		}
		abstract = exposed(abstract)
		if abstract.IsNil() {
			// Still dialing.
			continue
		}
		concrete := abstract.Elem()
		if concrete.Kind() != reflect.Pointer || concrete.Elem().Kind() != reflect.Struct {
			return nil, errUnexpectedLayout
		}
		clientConn := concrete.Elem().FieldByName("clientConn")
		if !clientConn.IsValid() {
			// Not an h2mux session.
			continue
		}
		conn, ok := exposed(clientConn).Interface().(*http2.ClientConn)
		if !ok {
			return nil, errUnexpectedLayout
		}
		if conn != nil {
			carriers = append(carriers, conn)
		}
	}
	return carriers, nil
}

// exposed returns an addressable field value without the read-only flag
// reflection puts on unexported fields.
func exposed(field reflect.Value) reflect.Value {
	return reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
}
