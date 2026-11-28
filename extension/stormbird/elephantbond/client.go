package elephantbond

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/extension/stormbird/telemetry"
)

// ClientOptions configures the client-side transparent L4 elephant_bond dialer.
type ClientOptions struct {
	// DialTunnel opens one underlying sub-tunnel to the exit elephant_bond server
	// (e.g. via tier_sticky concurrency-aware P2C across multiple JMS -> OVH entries).
	DialTunnel func(ctx context.Context) (net.Conn, error)
	// Heuristic controls lazy scale-up K=1..6 based on bytes transferred & speed.
	Heuristic HeuristicConfig
	// MaxWindowBytes bounds client reassembly buffer (default 16 MiB).
	MaxWindowBytes int64
	// Telemetry optionally writes Clio-compatible elephant_bond_session records.
	Telemetry *telemetry.Store
}

// Client dials transparent L4 bonded streams.
type Client struct {
	opts ClientOptions
}

func NewClient(opts ClientOptions) *Client {
	if opts.MaxWindowBytes <= 0 {
		opts.MaxWindowBytes = DefaultMaxWindowBytes
	}
	if opts.Heuristic.MaxWorkers <= 0 {
		opts.Heuristic.MaxWorkers = DefaultMaxWorkers
	}
	if opts.Heuristic.UpgradeBytes <= 0 {
		opts.Heuristic.UpgradeBytes = DefaultUpgradeBytes
	}
	if opts.Heuristic.TargetMBps <= 0 {
		opts.Heuristic.TargetMBps = DefaultTargetMBps
	}
	return &Client{opts: opts}
}

// Dial opens a standard net.Conn backed by lazy L4 chunk bonding.
// Small flows stay on 1 connection; sustained large downloads transparently
// scale up to K=2..6 staggered worker tunnels with work-stealing & tail hedging.
func (c *Client) Dial(ctx context.Context, dest string) (net.Conn, error) {
	primary, err := c.opts.DialTunnel(ctx)
	if err != nil {
		return nil, err
	}
	var sid SessionID
	_, _ = rand.Read(sid[:])
	if err := WriteHandshake(primary, Handshake{Role: RolePrimary, SessionID: sid, Dest: dest}); err != nil {
		_ = primary.Close()
		return nil, err
	}
	if err := writeCreditFrame(primary, 2); err != nil {
		_ = primary.Close()
		return nil, err
	}
	bc := newBondedConn(c, sid, dest, primary)
	bc.startTunnelReader(primary, true)
	return bc, nil
}

type rxChunk struct {
	data  []byte
	isEOF bool
}

type bondedConn struct {
	cli       *Client
	sid       SessionID
	dest      string
	primary   net.Conn
	primaryMu sync.Mutex
	startedAt time.Time

	ctx    context.Context
	cancel context.CancelFunc

	mu         sync.Mutex
	cond       *sync.Cond
	chunks     map[uint64]rxChunk
	nextReadID uint64
	buffered   int64
	curBuf     []byte
	curOff     int
	eofReached bool
	fatalErr   error
	closed     bool
	tunnels    []net.Conn
	workers    int // active + spawning worker count (starts at 1 for primary)
	maxWorkers int
	bytesDown  int64
	bytesUp    int64
	chunksDone uint64
	dedupCount uint64
	closeOnce  sync.Once
	wg         sync.WaitGroup
}

func newBondedConn(cli *Client, sid SessionID, dest string, primary net.Conn) *bondedConn {
	ctx, cancel := context.WithCancel(context.Background())
	bc := &bondedConn{
		cli:        cli,
		sid:        sid,
		dest:       dest,
		primary:    primary,
		startedAt:  time.Now(),
		ctx:        ctx,
		cancel:     cancel,
		chunks:     make(map[uint64]rxChunk),
		tunnels:    []net.Conn{primary},
		workers:    1,
		maxWorkers: 1,
	}
	bc.cond = sync.NewCond(&bc.mu)
	return bc
}

func (bc *bondedConn) startTunnelReader(conn net.Conn, isPrimary bool) {
	bc.wg.Add(1)
	go func() {
		defer bc.wg.Done()
		var writeMu sync.Mutex
		for {
			ftype, body, err := readFrame(conn)
			if err != nil {
				bc.onTunnelError(conn, isPrimary, err)
				return
			}
			switch ftype {
			case FrameData:
				if len(body) < 9 {
					bc.onTunnelError(conn, isPrimary, errors.New("short FrameData"))
					return
				}
				chunkID := binary.BigEndian.Uint64(body[0:8])
				flags := body[8]
				payload := body[9:]

				// Acknowledge immediately so server releases window; apply backpressure
				// before granting the next pull credit if local reader is behind.
				bc.mu.Lock()
				already := chunkID < bc.nextReadID
				if !already {
					_, already = bc.chunks[chunkID]
				}
				if already {
					bc.dedupCount++
				} else {
					bc.chunks[chunkID] = rxChunk{data: payload, isEOF: flags&FlagEOF != 0}
					bc.buffered += int64(len(payload))
					bc.bytesDown += int64(len(payload))
					bc.chunksDone++
					bc.cond.Broadcast()
				}
				shouldScale := bc.maybePlanScaleLocked()
				bc.mu.Unlock()

				if shouldScale > 0 {
					bc.spawnWorkers(shouldScale)
				}

				writeMu.Lock()
				if isPrimary {
					bc.primaryMu.Lock()
				}
				ackErr := writeAckFrame(conn, chunkID)
				if isPrimary {
					bc.primaryMu.Unlock()
				}
				writeMu.Unlock()
				if ackErr != nil {
					bc.onTunnelError(conn, isPrimary, ackErr)
					return
				}

				if flags&FlagEOF != 0 {
					continue
				}

				// Wait until client reassembly buffer has headroom before requesting next chunk.
				bc.mu.Lock()
				for !bc.closed && !bc.eofReached && bc.buffered >= bc.cli.opts.MaxWindowBytes {
					bc.cond.Wait()
				}
				stop := bc.closed || bc.eofReached
				bc.mu.Unlock()
				if stop {
					return
				}

				writeMu.Lock()
				if isPrimary {
					bc.primaryMu.Lock()
				}
				credErr := writeCreditFrame(conn, 1)
				if isPrimary {
					bc.primaryMu.Unlock()
				}
				writeMu.Unlock()
				if credErr != nil {
					bc.onTunnelError(conn, isPrimary, credErr)
					return
				}
			case FrameClose:
				if isPrimary {
					msg := string(body)
					if msg == "" {
						msg = "remote closed"
					}
					bc.fail(errors.New(msg))
				}
				return
			}
		}
	}()
}

func (bc *bondedConn) maybePlanScaleLocked() int {
	if bc.closed || bc.eofReached {
		return 0
	}
	elapsed := time.Since(bc.startedAt).Seconds()
	recentMBps := 0.0
	if elapsed > 0.25 {
		recentMBps = (float64(bc.bytesDown) / MiB) / elapsed
	}
	desired := TargetWorkersForFlow(bc.bytesDown, recentMBps, bc.cli.opts.Heuristic)
	if desired <= bc.workers {
		return 0
	}
	prev := bc.workers
	delta := desired - bc.workers
	bc.workers = desired
	if desired > bc.maxWorkers {
		bc.maxWorkers = desired
	}
	if bc.cli.opts.Telemetry != nil {
		bc.cli.opts.Telemetry.Emit(telemetry.Record{
			Level:   "info",
			Service: "sing-box.elephant_bond",
			Code:    "heuristic_scale_up",
			Msg:     "scaled elephant_bond workers",
			Fields: map[string]any{
				"dest":         bc.dest,
				"bytes_down":   bc.bytesDown,
				"recent_mbps":  math.Round(recentMBps*100) / 100,
				"prev_workers": prev,
				"new_workers":  desired,
				"chunk_bytes":  ChunkSizeForFlow(bc.bytesDown, bc.cli.opts.Heuristic.UpgradeBytes),
			},
		})
	}
	return delta
}

func (bc *bondedConn) spawnWorkers(count int) {
	for i := 0; i < count; i++ {
		idx := i
		bc.wg.Add(1)
		go func() {
			defer bc.wg.Done()
			if !bc.cli.opts.Heuristic.DisableStagger {
				delay := time.Duration(idx+1)*120*time.Millisecond + time.Duration(mrand.Int64N(180))*time.Millisecond
				t := time.NewTimer(delay)
				select {
				case <-bc.ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
			dialCtx, cancel := context.WithTimeout(bc.ctx, 8*time.Second)
			conn, err := bc.cli.opts.DialTunnel(dialCtx)
			cancel()
			if err != nil {
				bc.mu.Lock()
				bc.workers--
				bc.mu.Unlock()
				return
			}
			if err := WriteHandshake(conn, Handshake{Role: RoleWorker, SessionID: bc.sid}); err != nil {
				_ = conn.Close()
				bc.mu.Lock()
				bc.workers--
				bc.mu.Unlock()
				return
			}
			if err := writeCreditFrame(conn, 2); err != nil {
				_ = conn.Close()
				bc.mu.Lock()
				bc.workers--
				bc.mu.Unlock()
				return
			}
			bc.mu.Lock()
			if bc.closed || bc.eofReached {
				bc.mu.Unlock()
				_ = conn.Close()
				return
			}
			bc.tunnels = append(bc.tunnels, conn)
			bc.mu.Unlock()
			bc.startTunnelReader(conn, false)
		}()
	}
}

func (bc *bondedConn) onTunnelError(conn net.Conn, isPrimary bool, err error) {
	_ = conn.Close()
	bc.mu.Lock()
	if bc.closed || bc.eofReached {
		bc.mu.Unlock()
		return
	}
	bc.workers = max(0, bc.workers-1)
	if isPrimary && bc.workers == 0 {
		bc.mu.Unlock()
		bc.fail(err)
		return
	}
	bc.mu.Unlock()
}

func (bc *bondedConn) fail(err error) {
	bc.mu.Lock()
	if bc.fatalErr == nil {
		bc.fatalErr = err
	}
	bc.cond.Broadcast()
	bc.mu.Unlock()
}

func (bc *bondedConn) Read(p []byte) (int, error) {
	for {
		if bc.curOff < len(bc.curBuf) {
			n := copy(p, bc.curBuf[bc.curOff:])
			bc.curOff += n
			if bc.curOff >= len(bc.curBuf) {
				bc.curBuf = nil
				bc.curOff = 0
			}
			return n, nil
		}

		bc.mu.Lock()
		for {
			if ch, ok := bc.chunks[bc.nextReadID]; ok {
				delete(bc.chunks, bc.nextReadID)
				bc.nextReadID++
				bc.buffered -= int64(len(ch.data))
				if bc.buffered < 0 {
					bc.buffered = 0
				}
				if ch.isEOF {
					bc.eofReached = true
				}
				bc.cond.Broadcast()
				bc.curBuf = ch.data
				bc.curOff = 0
				eof := ch.isEOF && len(ch.data) == 0
				bc.mu.Unlock()
				if eof {
					return 0, io.EOF
				}
				break
			}
			if bc.eofReached {
				bc.mu.Unlock()
				return 0, io.EOF
			}
			if bc.fatalErr != nil {
				err := bc.fatalErr
				bc.mu.Unlock()
				return 0, err
			}
			if bc.closed {
				bc.mu.Unlock()
				return 0, net.ErrClosed
			}
			bc.cond.Wait()
		}
	}
}

func (bc *bondedConn) Write(p []byte) (int, error) {
	bc.primaryMu.Lock()
	defer bc.primaryMu.Unlock()
	if err := writeUploadFrame(bc.primary, 0, p); err != nil {
		return 0, err
	}
	bc.mu.Lock()
	bc.bytesUp += int64(len(p))
	bc.mu.Unlock()
	return len(p), nil
}

func (bc *bondedConn) CloseWrite() error {
	bc.primaryMu.Lock()
	defer bc.primaryMu.Unlock()
	return writeUploadFrame(bc.primary, FlagEOF, nil)
}

func (bc *bondedConn) Close() error {
	bc.closeOnce.Do(func() {
		bc.cancel()
		bc.primaryMu.Lock()
		_ = writeFrame(bc.primary, FrameClose, nil)
		bc.primaryMu.Unlock()

		bc.mu.Lock()
		bc.closed = true
		tunnels := append([]net.Conn(nil), bc.tunnels...)
		bytesDown := bc.bytesDown
		bytesUp := bc.bytesUp
		maxW := bc.maxWorkers
		chunks := bc.chunksDone
		dedups := bc.dedupCount
		bc.cond.Broadcast()
		bc.mu.Unlock()

		for _, t := range tunnels {
			_ = t.Close()
		}
		bc.wg.Wait()

		if bc.cli.opts.Telemetry != nil {
			dur := time.Since(bc.startedAt)
			mbps := 0.0
			if dur > 0 {
				mbps = math.Round((float64(bytesDown)/MiB)/dur.Seconds()*100) / 100
			}
			bc.cli.opts.Telemetry.Emit(telemetry.Record{
				Level:   "info",
				Service: "sing-box.elephant_bond",
				Code:    "elephant_bond_session",
				Msg:     "bonded session completed",
				Fields: map[string]any{
					"dest":              bc.dest,
					"bytes_down":        bytesDown,
					"bytes_up":          bytesUp,
					"duration_ms":       dur.Milliseconds(),
					"speed_mbps":        mbps,
					"max_workers_used":  maxW,
					"upgrade_triggered": maxW > 1,
					"chunks_delivered":  chunks,
					"hedge_dedups":      dedups,
				},
			})
		}
	})
	return nil
}

func (bc *bondedConn) LocalAddr() net.Addr                { return bc.primary.LocalAddr() }
func (bc *bondedConn) RemoteAddr() net.Addr               { return bc.primary.RemoteAddr() }
func (bc *bondedConn) SetDeadline(t time.Time) error      { return bc.primary.SetDeadline(t) }
func (bc *bondedConn) SetReadDeadline(t time.Time) error  { return bc.primary.SetReadDeadline(t) }
func (bc *bondedConn) SetWriteDeadline(t time.Time) error { return bc.primary.SetWriteDeadline(t) }

// Stats returns live diagnostics (used by tests & metrics).
func (bc *bondedConn) MaxWorkersUsed() int {
	bc.mu.Lock()
	defer bc.mu.Unlock()
	return bc.maxWorkers
}

var _ atomic.Int64
