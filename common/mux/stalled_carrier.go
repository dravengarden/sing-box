package mux

import (
	"cmp"
	"context"
	"errors"
	"maps"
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
// After such a timeout the client PINGs every h2mux carrier, retires the
// ones that do not answer and holds new streams until the check settles.
// Active carriers get further PINGs off the replay path, and are force-closed
// only once they miss one without delivering any data while it was pending: on
// a lossy path a bulk download queues the answer for longer than any useful
// PING timeout, and closing that carrier would cut a working transfer.
// A stream whose pre-response bytes cannot cause effects at the destination
// is replayed once after the check, on a carrier that answered.
const (
	// Bound on a carrier's PING acknowledgement after a stream open timed
	// out: sing-mux's own open budget. A healthy carrier answers within one
	// round trip, and a transient queue rarely holds a control frame this
	// long; a carrier that cannot return one within it also fails every new
	// stream's open. The stalls seen in practice last well beyond it (14 s+).
	carrierPingTimeout = mux.TCPTimeout
	// Allow a burst of queued data to drain before checking again.
	carrierConfirmGrace   = 5 * time.Second
	carrierConfirmTimeout = 10 * time.Second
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

type muxCarrier interface {
	// ID stays comparable and stable across snapshots of the session list.
	ID() any
	Ping(ctx context.Context) error
	State() http2.ClientConnState
	// Received counts the bytes delivered so far; ok is false when unknown.
	Received() (count uint64, ok bool)
	Retire()
	Shutdown(ctx context.Context) error
	Close() error
}

type h2Carrier struct {
	*http2.ClientConn
	access   *sync.Mutex
	remove   reflect.Value
	element  reflect.Value
	progress *progressConn
}

func (c *h2Carrier) ID() any { return c.ClientConn }

func (c *h2Carrier) Received() (uint64, bool) {
	if c.progress == nil {
		return 0, false
	}
	return c.progress.received.Load(), true
}

// Retire detaches the session before SetDoNotReuse makes State report
// Closing. Otherwise sing-mux's next offer would close its active streams.
// releaseStream tolerates a nil element, just as it does after a reset.
func (c *h2Carrier) Retire() {
	c.access.Lock()
	defer c.access.Unlock()
	if !c.element.IsNil() {
		c.remove.Call([]reflect.Value{c.element})
		c.element.SetZero()
	}
	c.SetDoNotReuse()
}

func (c *h2Carrier) Shutdown(ctx context.Context) error {
	// The legacy x/net transport (Go 1.26 or http2legacy) sends GOAWAY
	// from Shutdown. The peer replies with GOAWAY, which calls sing-mux's
	// MarkDead and force-closes live streams. SetDoNotReuse already closes
	// this transport on the last stream, so wait for its read loop to exit.
	done := reflect.ValueOf(c.ClientConn).Elem().FieldByName("readerDone")
	if done.IsValid() && done.Type() == reflect.TypeFor[chan struct{}]() {
		select {
		case <-exposed(done).Interface().(chan struct{}):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return c.ClientConn.Shutdown(ctx)
}

// The watcher, Reset and Close may race to force-close a retired carrier.
type retiredCarrier struct {
	muxCarrier
	closeOnce sync.Once
}

func (c *retiredCarrier) forceClose() {
	c.closeOnce.Do(func() { _ = c.Close() })
}

// carrierGuard checks h2mux carriers after a stream open timed out.
type carrierGuard struct {
	logger   logger.Logger
	carriers func() []muxCarrier

	pingTimeout    time.Duration
	confirmGrace   time.Duration
	confirmTimeout time.Duration

	access      sync.Mutex
	check       chan struct{}
	drainCtx    context.Context
	drainCancel context.CancelFunc
	closed      bool

	// Detached sessions are owned by the guard until shutdown completes.
	retiredMu sync.Mutex
	retired   map[any]*retiredCarrier
}

func (g *carrierGuard) Reset() {
	g.stopDrains(false)
}

func (g *carrierGuard) Close() {
	g.stopDrains(true)
}

func (g *carrierGuard) stopDrains(permanent bool) {
	// Cancel under retiredMu so an old check cannot detach another carrier
	// after we take ownership of this epoch's retired sessions.
	g.retiredMu.Lock()
	g.access.Lock()
	g.closed = g.closed || permanent
	if g.drainCancel != nil {
		g.drainCancel()
		g.drainCtx, g.drainCancel = nil, nil
	}
	g.check = nil
	retired := g.retired
	g.retired = nil
	g.access.Unlock()
	g.retiredMu.Unlock()
	for _, carrier := range retired {
		carrier.forceClose()
	}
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
	if g.closed {
		done := make(chan struct{})
		close(done)
		return done
	}
	if g.check == nil {
		if g.drainCtx == nil {
			g.drainCtx, g.drainCancel = context.WithCancel(context.Background())
		}
		g.check = make(chan struct{})
		go g.run(g.drainCtx, g.check)
	}
	return g.check
}

// wait holds a new stream while a check runs, so it is not placed on a
// carrier about to be retired. It never fails a dial: it stops waiting early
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

func (g *carrierGuard) run(drainCtx context.Context, done chan struct{}) {
	defer func() {
		g.access.Lock()
		if g.check == done {
			g.check = nil
		}
		g.access.Unlock()
		close(done)
	}()
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		g.checkCarriers(drainCtx)
	}()
	timer := time.NewTimer(carrierCheckTimeout)
	defer timer.Stop()
	select {
	case <-finished:
	case <-drainCtx.Done():
	case <-timer.C:
		g.logger.Debug("mux carrier check overran ", carrierCheckTimeout, ", reopening new streams")
	}
}

// checkCarriers waits for retirement, never for confirmation or close.
func (g *carrierGuard) checkCarriers(drainCtx context.Context) {
	g.retiredMu.Lock()
	retired := maps.Clone(g.retired)
	g.retiredMu.Unlock()
	if drainCtx.Err() != nil {
		return
	}

	var group sync.WaitGroup
	for _, carrier := range g.carriers() {
		if retired[carrier.ID()] == nil {
			group.Go(func() { g.checkCarrier(drainCtx, carrier) })
		}
	}
	for _, carrier := range retired {
		if carrier.State().Closed {
			g.forget(carrier)
		}
	}
	group.Wait()
}

func (g *carrierGuard) forget(carrier *retiredCarrier) {
	g.retiredMu.Lock()
	if g.retired[carrier.ID()] == carrier {
		delete(g.retired, carrier.ID())
	}
	g.retiredMu.Unlock()
}

func (g *carrierGuard) checkCarrier(drainCtx context.Context, carrier muxCarrier) {
	state := carrier.State()
	if state.Closed || state.Closing {
		return
	}
	timeout := cmp.Or(g.pingTimeout, carrierPingTimeout)
	ctx, cancel := context.WithTimeout(drainCtx, timeout)
	start := time.Now()
	before, _ := carrier.Received()
	err := carrier.Ping(ctx)
	cancel()
	if err == nil {
		g.logger.Debug("mux carrier answered PING in ", time.Since(start).Round(time.Millisecond), " with ", state.StreamsActive, " streams")
		return
	}

	state = carrier.State()
	if state.Closed {
		return
	}
	// Serialize detachment with Reset, Close and checks that outlived
	// carrierCheckTimeout. Only the first failure starts a watcher.
	g.retiredMu.Lock()
	if drainCtx.Err() != nil || g.retired[carrier.ID()] != nil {
		g.retiredMu.Unlock()
		return
	}
	if g.retired == nil {
		g.retired = make(map[any]*retiredCarrier)
	}
	carrier.Retire()
	retired := &retiredCarrier{muxCarrier: carrier}
	g.retired[carrier.ID()] = retired
	g.retiredMu.Unlock()

	after, _ := carrier.Received()
	if after > before {
		guardStats.quarantinedReceiving.Add(1)
	} else {
		guardStats.quarantinedSilent.Add(1)
	}
	g.logger.Warn("mux carrier quarantined: no PING answer within ", timeout, " (", err, "), received ", after-before, " bytes meanwhile, retiring with ", state.StreamsActive, " streams")
	go g.drain(drainCtx, retired, state.StreamsActive)
}

// activeStreams closes a retired carrier once its last stream has left.
func (c *retiredCarrier) activeStreams() int {
	state := c.State()
	if state.Closed {
		return 0
	}
	if state.StreamsActive == 0 {
		c.forceClose()
	}
	return state.StreamsActive
}

func (g *carrierGuard) drain(drainCtx context.Context, carrier *retiredCarrier, active int) {
	defer g.forget(carrier)
	if active == 0 {
		carrier.forceClose()
		return
	}
	for kept := false; ; kept = true {
		timer := time.NewTimer(cmp.Or(g.confirmGrace, carrierConfirmGrace))
		select {
		case <-drainCtx.Done():
			timer.Stop()
			return // Reset or Close owns the remaining carriers.
		case <-timer.C:
		}
		if carrier.activeStreams() == 0 {
			return
		}

		before, _ := carrier.Received()
		ctx, cancel := context.WithTimeout(drainCtx, cmp.Or(g.confirmTimeout, carrierConfirmTimeout))
		start := time.Now()
		err := carrier.Ping(ctx)
		cancel()
		elapsed := time.Since(start).Round(time.Millisecond)
		if drainCtx.Err() != nil {
			return
		}
		active = carrier.activeStreams()
		if active == 0 {
			return
		}
		if err == nil {
			guardStats.recovered.Add(1)
			g.logger.Info("draining mux carrier answered confirmation PING in ", elapsed, " with ", active, " active streams")
			if err := carrier.Shutdown(drainCtx); err != nil {
				carrier.forceClose()
			}
			return
		}
		// The streams still get their data; only the answer is queued behind
		// it. The carrier takes no new streams and closes with its last one.
		if after, _ := carrier.Received(); after > before {
			guardStats.keptReceiving.Add(1)
			if !kept {
				g.logger.Info("draining mux carrier missed confirmation PING after ", elapsed, " but received ", after-before, " bytes, keeping ", active, " active streams")
			}
			continue
		}
		guardStats.forceClosed.Add(1)
		g.logger.Warn("draining mux carrier failed confirmation PING after ", elapsed, " (", err, ") and received nothing, closing with ", active, " active streams")
		carrier.forceClose()
		return
	}
}

// sing-mux keeps its carriers' h2 client connections unexported. The guard
// reaches them by reflection over the pinned layout below; if an upgrade
// changes it, the guard finds no carriers (and says so once) and replay still
// works, only without quarantine. Only h2mux clients have a guard, so a
// session without an h2 client connection is an unexpected layout.
// TestH2MuxCarrierIntrospection pins the layout.
//
//	mux.Client{access sync.Mutex; connections list.List[*clientSession]}
//	clientSession{abstractSession; element *list.Element[*clientSession]}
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
	connections := exposed(connectionsField).Addr()
	array := connections.MethodByName("Array")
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
	elementField, ok := sessionsType.Elem().Elem().FieldByName("element")
	remove := connections.MethodByName("Remove")
	if !ok || elementField.Type.Kind() != reflect.Pointer || !remove.IsValid() ||
		remove.Type().NumIn() != 1 || remove.Type().In(0) != elementField.Type ||
		remove.Type().NumOut() != 1 || remove.Type().Out(0) != sessionsType.Elem() {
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
			element := exposed(session.Elem().FieldByIndex(elementField.Index))
			if element.IsNil() {
				return nil, errUnexpectedLayout
			}
			carriers = append(carriers, &h2Carrier{ClientConn: conn, access: access, remove: remove, element: element, progress: carrierProgress(conn)})
		}
	}
	return carriers, nil
}

// exposed returns an addressable field value without the read-only flag
// reflection puts on unexported fields.
func exposed(field reflect.Value) reflect.Value {
	return reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem()
}
