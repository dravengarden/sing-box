package elephantbond

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// ServerOptions configures the exit-side (OVH) elephant_bond server.
type ServerOptions struct {
	// DialOrigin dials the upstream destination from the exit host.
	DialOrigin func(ctx context.Context, addr string) (net.Conn, error)
	// MaxWindowBytes bounds buffered unacknowledged chunks per session (default 16 MiB).
	MaxWindowBytes int64
	// ChunkTimeout triggers automatic chunk re-queue if unacked (default 8s).
	ChunkTimeout time.Duration
	// UpgradeBytes controls adaptive chunk step-up threshold (default 1.5 MiB).
	UpgradeBytes int64
}

// Server coordinates bonded sessions on the exit node (OVH).
type Server struct {
	opts     ServerOptions
	mu       sync.Mutex
	sessions map[SessionID]*serverSession
}

func NewServer(opts ServerOptions) *Server {
	if opts.DialOrigin == nil {
		var d net.Dialer
		opts.DialOrigin = func(ctx context.Context, addr string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	if opts.MaxWindowBytes <= 0 {
		opts.MaxWindowBytes = DefaultMaxWindowBytes
	}
	if opts.ChunkTimeout <= 0 {
		opts.ChunkTimeout = DefaultChunkTimeout
	}
	if opts.UpgradeBytes <= 0 {
		opts.UpgradeBytes = DefaultUpgradeBytes
	}
	return &Server{
		opts:     opts,
		sessions: make(map[SessionID]*serverSession),
	}
}

// HandleConn handles an incoming Primary or Worker sub-tunnel connection.
func (s *Server) HandleConn(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	hs, err := ReadHandshake(conn)
	if err != nil {
		return err
	}
	if hs.Role == RolePrimary {
		origin, err := s.opts.DialOrigin(ctx, hs.Dest)
		if err != nil {
			_ = writeFrame(conn, FrameClose, []byte(err.Error()))
			return err
		}
		sess := newServerSession(s, hs.SessionID, origin)
		s.mu.Lock()
		s.sessions[hs.SessionID] = sess
		s.mu.Unlock()
		defer func() {
			sess.close()
			s.mu.Lock()
			delete(s.sessions, hs.SessionID)
			s.mu.Unlock()
		}()
		go sess.readOriginLoop()
		return sess.serveTunnel(conn, true)
	}

	// Worker sub-tunnel attaches to existing session (wait briefly in case worker
	// races ahead of primary registration).
	var sess *serverSession
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.Lock()
		sess = s.sessions[hs.SessionID]
		s.mu.Unlock()
		if sess != nil {
			break
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return errors.New("elephantbond session not found")
		}
		time.Sleep(15 * time.Millisecond)
	}
	return sess.serveTunnel(conn, false)
}

type outboundChunk struct {
	id         uint64
	flags      byte
	data       []byte
	assignedAt time.Time
	hedged     bool
	acked      bool
}

type serverSession struct {
	srv    *Server
	id     SessionID
	origin net.Conn

	mu            sync.Mutex
	cond          *sync.Cond
	pending       []*outboundChunk          // ready to dispatch (including retries)
	inFlight      map[uint64]*outboundChunk // dispatched, awaiting FrameAck
	bufferedBytes int64
	nextChunkID   uint64
	totalRead     int64
	originEOF     bool
	closed        bool
	closeOnce     sync.Once
	doneCh        chan struct{}

	retries   atomic.Int64
	hedgeSent atomic.Int64
}

func newServerSession(srv *Server, id SessionID, origin net.Conn) *serverSession {
	ss := &serverSession{
		srv:      srv,
		id:       id,
		origin:   origin,
		inFlight: make(map[uint64]*outboundChunk),
		doneCh:   make(chan struct{}),
	}
	ss.cond = sync.NewCond(&ss.mu)
	go ss.stallReaperLoop()
	return ss
}

func (ss *serverSession) close() {
	ss.closeOnce.Do(func() {
		ss.mu.Lock()
		ss.closed = true
		ss.cond.Broadcast()
		ss.mu.Unlock()
		close(ss.doneCh)
		_ = ss.origin.Close()
	})
}

func (ss *serverSession) readOriginLoop() {
	defer func() {
		ss.mu.Lock()
		if !ss.originEOF {
			ss.originEOF = true
			ch := &outboundChunk{id: ss.nextChunkID, flags: FlagEOF}
			ss.nextChunkID++
			ss.pending = append(ss.pending, ch)
			ss.cond.Broadcast()
		}
		ss.mu.Unlock()
	}()

	for {
		ss.mu.Lock()
		for !ss.closed && ss.bufferedBytes >= ss.srv.opts.MaxWindowBytes {
			ss.cond.Wait()
		}
		if ss.closed {
			ss.mu.Unlock()
			return
		}
		targetSize := ChunkSizeForFlow(ss.totalRead, ss.srv.opts.UpgradeBytes)
		ss.mu.Unlock()

		buf := make([]byte, targetSize)
		// Read up to targetSize; for small interactive flows (<UpgradeBytes) deliver
		// the first non-zero Read immediately so interactive TTFB is NEVER delayed!
		var n int
		var err error
		if targetSize <= 64*KiB {
			n, err = ss.origin.Read(buf)
		} else {
			n, err = io.ReadFull(ss.origin, buf)
			if errors.Is(err, io.ErrUnexpectedEOF) {
				err = io.EOF
			}
		}

		if n > 0 {
			var flags byte
			if errors.Is(err, io.EOF) {
				flags = FlagEOF
			}
			ss.mu.Lock()
			ch := &outboundChunk{id: ss.nextChunkID, flags: flags, data: buf[:n]}
			ss.nextChunkID++
			ss.totalRead += int64(n)
			ss.bufferedBytes += int64(n)
			ss.pending = append(ss.pending, ch)
			if flags&FlagEOF != 0 {
				ss.originEOF = true
			}
			ss.cond.Broadcast()
			ss.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

// stallReaperLoop re-queues any chunk whose worker has stalled beyond ChunkTimeout
// so another healthy worker steals it transparently.
func (ss *serverSession) stallReaperLoop() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ss.doneCh:
			return
		case now := <-t.C:
			ss.mu.Lock()
			requeued := false
			for id, ch := range ss.inFlight {
				if !ch.acked && now.Sub(ch.assignedAt) >= ss.srv.opts.ChunkTimeout {
					delete(ss.inFlight, id)
					ch.hedged = false
					ss.pending = append([]*outboundChunk{ch}, ss.pending...)
					ss.retries.Add(1)
					requeued = true
				}
			}
			if requeued {
				ss.cond.Broadcast()
			}
			ss.mu.Unlock()
		}
	}
}

func (ss *serverSession) nextChunkForWorker() (*outboundChunk, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for {
		if ss.closed {
			return nil, false
		}
		if len(ss.pending) > 0 {
			ch := ss.pending[0]
			ss.pending = ss.pending[1:]
			ch.assignedAt = time.Now()
			ss.inFlight[ch.id] = ch
			return ch, false
		}
		// Tail speculative hedge: when origin hit EOF and only in-flight stragglers
		// remain, let an idle worker speculatively duplicate the oldest unacked chunk!
		if ss.originEOF && len(ss.inFlight) > 0 {
			var oldest *outboundChunk
			for _, ch := range ss.inFlight {
				if ch.acked || ch.hedged {
					continue
				}
				if oldest == nil || ch.id < oldest.id {
					oldest = ch
				}
			}
			if oldest != nil {
				oldest.hedged = true
				ss.hedgeSent.Add(1)
				return oldest, true
			}
			// All remaining chunks already hedged; wait until acked or retried.
			ss.cond.Wait()
			continue
		}
		if ss.originEOF && len(ss.inFlight) == 0 {
			return nil, false
		}
		ss.cond.Wait()
	}
}

func (ss *serverSession) ackChunk(id uint64) {
	ss.mu.Lock()
	if ch, ok := ss.inFlight[id]; ok {
		ch.acked = true
		delete(ss.inFlight, id)
		ss.bufferedBytes -= int64(len(ch.data))
		if ss.bufferedBytes < 0 {
			ss.bufferedBytes = 0
		}
		ss.cond.Broadcast()
	}
	ss.mu.Unlock()
}

func (ss *serverSession) requeueWorkerChunks(ids []uint64) {
	ss.mu.Lock()
	changed := false
	for _, id := range ids {
		if ch, ok := ss.inFlight[id]; ok && !ch.acked {
			delete(ss.inFlight, id)
			ch.hedged = false
			ss.pending = append([]*outboundChunk{ch}, ss.pending...)
			ss.retries.Add(1)
			changed = true
		}
	}
	if changed {
		ss.cond.Broadcast()
	}
	ss.mu.Unlock()
}

func (ss *serverSession) serveTunnel(conn net.Conn, isPrimary bool) error {
	var (
		writeMu      sync.Mutex
		creditCh     = make(chan struct{}, 64)
		ownedMu      sync.Mutex
		owned        = make(map[uint64]struct{})
		tunnelDone   = make(chan struct{})
		tunnelClosed sync.Once
	)
	closeTunnel := func() {
		tunnelClosed.Do(func() {
			close(tunnelDone)
			_ = conn.Close()
		})
	}
	defer func() {
		closeTunnel()
		ownedMu.Lock()
		ids := make([]uint64, 0, len(owned))
		for id := range owned {
			ids = append(ids, id)
		}
		ownedMu.Unlock()
		if len(ids) > 0 {
			ss.requeueWorkerChunks(ids)
		}
	}()

	// Writer goroutine: pulls chunks on demand when client grants credit!
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ss.doneCh:
				return
			case <-tunnelDone:
				return
			case <-creditCh:
			}
			ch, isHedge := ss.nextChunkForWorker()
			if ch == nil {
				return
			}
			if !isHedge {
				ownedMu.Lock()
				owned[ch.id] = struct{}{}
				ownedMu.Unlock()
			}
			writeMu.Lock()
			err := writeDataFrame(conn, ch.id, ch.flags, ch.data)
			writeMu.Unlock()
			if err != nil {
				closeTunnel()
				return
			}
		}
	}()

	// Reader loop: handles FrameCredit, FrameAck, FrameUpload (Primary), FrameClose.
	for {
		ftype, body, err := readFrame(conn)
		if err != nil {
			closeTunnel()
			wg.Wait()
			return err
		}
		switch ftype {
		case FrameCredit:
			if len(body) >= 2 {
				n := int(binary.BigEndian.Uint16(body[0:2]))
				for i := 0; i < n; i++ {
					select {
					case creditCh <- struct{}{}:
					default:
					}
				}
			}
		case FrameAck:
			if len(body) >= 8 {
				id := binary.BigEndian.Uint64(body[0:8])
				ownedMu.Lock()
				delete(owned, id)
				ownedMu.Unlock()
				ss.ackChunk(id)
			}
		case FrameUpload:
			if isPrimary && len(body) >= 1 {
				flags := body[0]
				payload := body[1:]
				if len(payload) > 0 {
					if _, wErr := ss.origin.Write(payload); wErr != nil {
						ss.close()
						wg.Wait()
						return wErr
					}
				}
				if flags&FlagEOF != 0 {
					if cw, ok := ss.origin.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}
			}
		case FrameClose:
			if isPrimary {
				ss.close()
			}
			closeTunnel()
			wg.Wait()
			return nil
		}
	}
}
