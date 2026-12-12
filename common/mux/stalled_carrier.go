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
	// out: sing-mux's own open budget. A healthy carrier answers within one
	// round trip, and a transient queue rarely holds a control frame this
	// long; a carrier that cannot return one within it also fails every new
	// stream's open. The stalls seen in practice last well beyond it (14 s+).
	carrierPingTimeout = mux.TCPTimeout
	// Bound on a whole check (enumeration, PINGs, retiring), so the gate on
	// new streams reopens on schedule even if a carrier misbehaves.
	carrierCheckTimeout = carrierPingTimeout + time.Second
	// A dial never waits on a check unless this much of its deadline would
	// remain for sing-mux to open the stream (up to a fresh carrier dial,
	// itself bounded by mux.TCPTimeout), so a check never spends a dial's
	// budget. Short-deadline dials such as health probes do not wait at all.
	guardWaitMargin = mux.TCPTimeout
	// Bound on a replacement stream's dial. It is detached from the original
	// dial's cancellation, which callers such as tier_sticky's dial race end
	// once the stream is handed over; it covers a check plus a carrier dial.
	replayDialTimeout = carrierCheckTimeout + mux.TCPTimeout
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
	// TLSPlaintext.length is at most 2^14; the slack tolerates lax clients.
	tlsRecordMaxLen = 1<<14 + 256
	// Handshake message header: msg_type and a 3-byte length.
	tlsHandshakeHeaderLen   = 4
	tlsHandshakeClientHello = 0x01
	// Largest plausible ClientHello (it may span records, e.g. with large
	// post-quantum key shares).
	tlsClientHelloMaxLen = 1 << 17
)

// tlsHandshakeOnly reports whether pre-response bytes are safe to send to the
// destination twice: nothing at all, or a TLS client's first flight, which
// starts with a ClientHello and holds only handshake records (and the
// compatibility ChangeCipherSpec), the last of which may be cut short in its
// body. It fails closed: application data (including TLS 1.3 0-RTT early
// data), alerts, any non-TLS protocol and any truncated header are not
// replayable, since a replay could repeat their effects.
func tlsHandshakeOnly(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	if len(b) < tlsRecordHeaderLen+tlsHandshakeHeaderLen || b[tlsRecordHeaderLen] != tlsHandshakeClientHello {
		return false
	}
	helloLen := int(b[6])<<16 | int(b[7])<<8 | int(b[8])
	if helloLen == 0 || helloLen > tlsClientHelloMaxLen {
		return false
	}
	for first := true; len(b) > 0; first = false {
		if len(b) < tlsRecordHeaderLen {
			return false
		}
		contentType, length := b[0], int(b[3])<<8|int(b[4])
		switch {
		case contentType == tlsRecordHandshake:
		case contentType == tlsRecordChangeCipherSpec && !first:
			if length != 1 {
				return false
			}
		default:
			return false
		}
		if b[1] != 3 || b[2] < 1 || b[2] > 4 || length == 0 || length > tlsRecordMaxLen {
			return false
		}
		if len(b) < tlsRecordHeaderLen+length {
			// The last record's body is still being written.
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
	SetDoNotReuse()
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
// carrier about to be closed. It never fails a dial: it stops waiting early
// enough to leave the dial guardWaitMargin of its deadline (dials with less
// do not wait) and gives up on cancellation, leaving the dial to report it.
func (g *carrierGuard) wait(ctx context.Context) {
	g.access.Lock()
	check := g.check
	g.access.Unlock()
	if check == nil {
		return
	}
	var budget <-chan time.Time
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline) - guardWaitMargin
		if remaining <= 0 {
			return
		}
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		budget = timer.C
	}
	select {
	case <-check:
	case <-budget:
	case <-ctx.Done():
	}
}

func (g *carrierGuard) run(done chan struct{}) {
	defer func() {
		g.access.Lock()
		g.check = nil
		g.access.Unlock()
		close(done)
	}()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		g.checkCarriers()
	}()
	timer := time.NewTimer(carrierCheckTimeout)
	defer timer.Stop()
	select {
	case <-finished:
	case <-timer.C:
		g.logger.Debug("mux carrier check overran ", carrierCheckTimeout, ", reopening new streams")
	}
}

// checkCarriers PINGs every live carrier and retires the ones that do not
// answer: marked not reusable at once, so sing-mux drops them on its next
// open, and closed in the background.
func (g *carrierGuard) checkCarriers() {
	var group sync.WaitGroup
	for _, carrier := range g.carriers() {
		group.Add(1)
		go func() {
			defer group.Done()
			state := carrier.State()
			if state.Closed || state.Closing {
				return
			}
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
			carrier.SetDoNotReuse()
			go carrier.Close()
		}()
	}
	group.Wait()
}

// sing-mux keeps its carriers' h2 client connections unexported. The guard
// reaches them by reflection over the pinned layout below; if an upgrade
// changes it, the guard finds no carriers (and says so once) and replay still
// works, only without quarantine. Only h2mux clients have a guard, so a
// session without an h2 client connection is an unexpected layout. TestH2MuxCarrierIntrospection pins the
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
	return introspectSessions(client)
}

// introspectSessions lists the h2 client connections of a sing-mux client
// (any pointer to a struct of its layout). It checks the whole reflected
// shape before touching a value and reports errUnexpectedLayout rather than
// panicking on anything else.
func introspectSessions(client any) (carriers []muxCarrier, err error) {
	defer func() {
		if recover() != nil {
			carriers, err = nil, errUnexpectedLayout
		}
	}()
	value := reflect.ValueOf(client)
	if value.Kind() != reflect.Pointer || value.IsNil() || value.Elem().Kind() != reflect.Struct {
		return nil, errUnexpectedLayout
	}
	value = value.Elem()
	accessField := value.FieldByName("access")
	connectionsField := value.FieldByName("connections")
	if !accessField.IsValid() || accessField.Type() != reflect.TypeFor[sync.Mutex]() ||
		!connectionsField.IsValid() || connectionsField.Kind() != reflect.Struct {
		return nil, errUnexpectedLayout
	}
	array := exposed(connectionsField).Addr().MethodByName("Array")
	if !array.IsValid() || array.Type().NumIn() != 0 || array.Type().NumOut() != 1 {
		return nil, errUnexpectedLayout
	}
	sessionsType := array.Type().Out(0)
	if sessionsType.Kind() != reflect.Slice || sessionsType.Elem().Kind() != reflect.Pointer || sessionsType.Elem().Elem().Kind() != reflect.Struct {
		return nil, errUnexpectedLayout
	}
	abstractField, ok := sessionsType.Elem().Elem().FieldByName("abstractSession")
	if !ok || abstractField.Type.Kind() != reflect.Interface {
		return nil, errUnexpectedLayout
	}
	clientConnType := reflect.TypeFor[*http2.ClientConn]()
	access := (*sync.Mutex)(unsafe.Pointer(accessField.UnsafeAddr()))
	access.Lock()
	defer access.Unlock()
	sessions := array.Call(nil)[0]
	for i := range sessions.Len() {
		session := sessions.Index(i)
		if session.IsNil() {
			return nil, errUnexpectedLayout
		}
		abstract := exposed(session.Elem().FieldByIndex(abstractField.Index))
		if abstract.IsNil() {
			// Still dialing.
			continue
		}
		concrete := abstract.Elem()
		if concrete.Kind() != reflect.Pointer || concrete.IsNil() || concrete.Elem().Kind() != reflect.Struct {
			return nil, errUnexpectedLayout
		}
		clientConnField, ok := concrete.Elem().Type().FieldByName("clientConn")
		if !ok || clientConnField.Type != clientConnType {
			return nil, errUnexpectedLayout
		}
		conn := exposed(concrete.Elem().FieldByIndex(clientConnField.Index)).Interface().(*http2.ClientConn)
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
