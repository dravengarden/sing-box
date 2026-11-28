package smartfetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/extension/stormbird/telemetry"
)

// Options configures a SmartFetch RoundTripper / puller.
type Options struct {
	// DialContext dials outbound TCP connections (e.g. via tier_sticky SOCKS/dialer).
	// If nil, net.Dialer{}.DialContext is used.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// MaxWorkers caps concurrent connections per download (default 6, hard cap 8).
	MaxWorkers int
	// MaxWindowBytes bounds in-memory out-of-order reassembly buffering (default 16 MiB).
	MaxWindowBytes int64
	// ChunkTimeout bounds a single chunk attempt before retry/stealing (default 10s).
	ChunkTimeout time.Duration
	// DisableStagger disables random worker ramp-up jitter (for deterministic tests).
	DisableStagger bool
	// FastPathMBps stops adding extra workers when worker #1 already exceeds this speed (default 12 MB/s).
	FastPathMBps float64
	// TLSConfig optionally overrides client TLS settings (e.g. for httptest.NewTLSServer).
	TLSConfig *tls.Config
	// Telemetry optionally records Clio-compatible smartfetch_summary records.
	Telemetry *telemetry.Store
}

// Fetcher implements http.RoundTripper and transparently accelerates eligible
// Range-capable GET requests with file-size heuristics, dynamic work-stealing,
// per-chunk timeout retries, and tail speculative hedging.
type Fetcher struct {
	opts      Options
	baseCli   *http.Client
	transport func() *http.Transport
}

// New constructs a Fetcher.
func New(opts Options) *Fetcher {
	if opts.MaxWorkers <= 0 {
		opts.MaxWorkers = DefaultMaxWorkers
	}
	if opts.MaxWindowBytes <= 0 {
		opts.MaxWindowBytes = DefaultMaxWindowBytes
	}
	if opts.ChunkTimeout <= 0 {
		opts.ChunkTimeout = DefaultChunkTimeout
	}
	if opts.FastPathMBps <= 0 {
		opts.FastPathMBps = 12.0
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		var d net.Dialer
		dialFn = d.DialContext
	}
	makeTransport := func() *http.Transport {
		var tlsCfg *tls.Config
		if opts.TLSConfig != nil {
			tlsCfg = opts.TLSConfig.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		return &http.Transport{
			DialContext:         dialFn,
			ForceAttemptHTTP2:   false, // Dedicated HTTP/1.1 keep-alive per worker = independent TCP+proxy tunnel
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     45 * time.Second,
			TLSClientConfig:     tlsCfg,
		}
	}
	return &Fetcher{
		opts:      opts,
		baseCli:   &http.Client{Transport: makeTransport()},
		transport: makeTransport,
	}
}

// RoundTrip implements http.RoundTripper. Non-GET, caller-Range, small (<1 MiB),
// or non-Range-capable origins fall back seamlessly to a standard single request.
func (f *Fetcher) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || req.Header.Get("Range") != "" || req.Header.Get("If-Range") != "" {
		return f.baseCli.Transport.RoundTrip(req)
	}

	probeReq := req.Clone(req.Context())
	probeReq.Method = http.MethodHead
	probeReq.Body = nil
	probeReq.Header.Set("Accept-Encoding", "identity")
	headResp, err := f.baseCli.Do(probeReq)
	if err != nil {
		return f.baseCli.Transport.RoundTrip(req)
	}
	_, _ = io.Copy(io.Discard, headResp.Body)
	_ = headResp.Body.Close()

	if headResp.StatusCode != http.StatusOK {
		return f.baseCli.Transport.RoundTrip(req)
	}
	acceptRanges := strings.ToLower(headResp.Header.Get("Accept-Ranges"))
	contentEncoding := strings.TrimSpace(headResp.Header.Get("Content-Encoding"))
	contentLen := headResp.ContentLength
	if contentLen <= 0 {
		if cl, err := strconv.ParseInt(headResp.Header.Get("Content-Length"), 10, 64); err == nil {
			contentLen = cl
		}
	}
	plan := PlanConcurrency(contentLen, f.opts.MaxWorkers)
	if !plan.UseRange || !strings.Contains(acceptRanges, "bytes") || (contentEncoding != "" && contentEncoding != "identity") {
		return f.baseCli.Transport.RoundTrip(req)
	}

	// Use the resolved final URL after any HEAD redirects so workers don't repeat 302s!
	resolvedURL := headResp.Request.URL.String()
	etag := headResp.Header.Get("ETag")
	lastMod := headResp.Header.Get("Last-Modified")

	if f.opts.Telemetry != nil {
		f.opts.Telemetry.Emit(telemetry.Record{
			Level:   "info",
			Service: "sing-box.smartfetch",
			Code:    "heuristic_decision",
			Msg:     "selected smartfetch concurrency plan",
			Fields: map[string]any{
				"file_bytes":      contentLen,
				"planned_workers": plan.Workers,
				"chunk_bytes":     plan.ChunkBytes,
				"use_range":       plan.UseRange,
				"stagger_min_ms":  plan.StaggerMin.Milliseconds(),
				"stagger_max_ms":  plan.StaggerMax.Milliseconds(),
			},
		})
	}
	reader := f.startStreamingPull(req.Context(), req.Header, resolvedURL, contentLen, etag, lastMod, plan)
	outHeader := headResp.Header.Clone()
	outHeader.Set("Content-Length", strconv.FormatInt(contentLen, 10))
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        outHeader,
		Body:          reader,
		ContentLength: contentLen,
		Request:       req,
	}, nil
}

// HTTPHandler exposes a zero-MITM local pull endpoint (`GET /fetch?url=https://...`)
// so CLI scripts or non-Go apps can stream multi-connection downloads effortlessly.
func (f *Fetcher) HTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := strings.TrimSpace(r.URL.Query().Get("url"))
		if !strings.HasPrefix(target, "https://") && !strings.HasPrefix(target, "http://") {
			http.Error(w, "invalid url parameter", http.StatusBadRequest)
			return
		}
		outReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if auth := r.Header.Get("Authorization"); auth != "" {
			outReq.Header.Set("Authorization", auth)
		}
		resp, err := f.RoundTrip(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for _, h := range []string{"Content-Type", "Content-Length", "ETag", "Last-Modified"} {
			if v := resp.Header.Get(h); v != "" {
				w.Header().Set(h, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
}

type rangeChunk struct {
	id         int
	start, end int64
	done       atomic.Bool
	hedged     atomic.Bool
}

type streamingReader struct {
	f          *Fetcher
	ctx        context.Context
	cancel     context.CancelFunc
	targetURL  string
	totalBytes int64
	plan       TransferPlan
	startedAt  time.Time

	mu          sync.Mutex
	cond        *sync.Cond
	chunks      map[int][]byte
	buffered    int64
	nextReadID  int
	totalChunks int
	curBuf      []byte
	curOff      int
	readBytes   int64
	fatalErr    error
	closed      bool

	retries   atomic.Int64
	hedgeWins atomic.Int64
	wg        sync.WaitGroup
	closeOnce sync.Once
}

func (f *Fetcher) startStreamingPull(
	parentCtx context.Context,
	reqHdr http.Header,
	targetURL string,
	totalBytes int64,
	etag, lastMod string,
	plan TransferPlan,
) io.ReadCloser {
	ctx, cancel := context.WithCancel(parentCtx)
	var jobs []*rangeChunk
	for off, id := int64(0), 0; off < totalBytes; off, id = off+plan.ChunkBytes, id+1 {
		end := off + plan.ChunkBytes - 1
		if end >= totalBytes {
			end = totalBytes - 1
		}
		jobs = append(jobs, &rangeChunk{id: id, start: off, end: end})
	}

	sr := &streamingReader{
		f:           f,
		ctx:         ctx,
		cancel:      cancel,
		targetURL:   targetURL,
		totalBytes:  totalBytes,
		plan:        plan,
		startedAt:   time.Now(),
		chunks:      make(map[int][]byte),
		totalChunks: len(jobs),
	}
	sr.cond = sync.NewCond(&sr.mu)

	var (
		qMu         sync.Mutex
		nextIdx     int
		inFlight    = make(map[int]*rangeChunk)
		completed   atomic.Int64
		fastPathHit atomic.Bool
		maxRetries  = int64(max(12, len(jobs)*3))
	)

	pickJob := func() (*rangeChunk, bool) {
		// Respect bounded sliding window so fast network never OOMs slow reader.
		sr.mu.Lock()
		for !sr.closed && sr.fatalErr == nil && sr.buffered >= f.opts.MaxWindowBytes {
			sr.cond.Wait()
		}
		stopped := sr.closed || sr.fatalErr != nil
		sr.mu.Unlock()
		if stopped {
			return nil, false
		}

		qMu.Lock()
		defer qMu.Unlock()
		for nextIdx < len(jobs) {
			j := jobs[nextIdx]
			nextIdx++
			if !j.done.Load() {
				inFlight[j.id] = j
				return j, false
			}
		}
		// Tail speculative hedge: when queue is drained and an idle worker is free,
		// race the oldest remaining in-flight straggler chunk (lowest chunk id first
		// because the ordered reader blocks on lowest nextReadID!).
		var oldest *rangeChunk
		for _, j := range inFlight {
			if j.done.Load() || j.hedged.Load() {
				continue
			}
			if oldest == nil || j.id < oldest.id {
				oldest = j
			}
		}
		if oldest != nil && oldest.hedged.CompareAndSwap(false, true) {
			return oldest, true
		}
		return nil, false
	}

	failAll := func(err error) {
		sr.mu.Lock()
		if sr.fatalErr == nil {
			sr.fatalErr = err
		}
		sr.cond.Broadcast()
		sr.mu.Unlock()
		cancel()
	}

	runWorker := func(workerIdx int) {
		defer sr.wg.Done()
		// Stagger workers >0 with randomized jitter to avoid synchronized SYN bursts.
		if workerIdx > 0 && !f.opts.DisableStagger && plan.StaggerMax > 0 {
			span := plan.StaggerMax - plan.StaggerMin
			delay := time.Duration(workerIdx) * (plan.StaggerMin + time.Duration(rand.Int64N(max(int64(span), 1))))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			// If worker #1 already proved this path is ultra-fast (e.g. LAN/direct),
			// keep concurrency lean (<=2) instead of spawning extra sockets.
			if workerIdx >= 2 && fastPathHit.Load() {
				return
			}
		}

		tr := f.transport()
		defer tr.CloseIdleConnections()
		cli := &http.Client{Transport: tr}

		for {
			if ctx.Err() != nil || completed.Load() >= int64(sr.totalChunks) {
				return
			}
			j, isHedge := pickJob()
			if j == nil {
				// Wait briefly if chunks are still in-flight (another may need hedging/retry)
				if completed.Load() >= int64(sr.totalChunks) {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(40 * time.Millisecond):
					continue
				}
			}

			cCtx, cCancel := context.WithTimeout(ctx, f.opts.ChunkTimeout)
			cStart := time.Now()
			data, err := fetchRangeChunk(cCtx, cli, reqHdr, targetURL, j.start, j.end, etag, lastMod)
			cDur := time.Since(cStart)
			cCancel()

			if err != nil {
				if ctx.Err() != nil || j.done.Load() {
					return
				}
				rCount := sr.retries.Add(1)
				if rCount > maxRetries {
					failAll(fmt.Errorf("smartfetch exceeded retries (%d): %w", rCount, err))
					return
				}
				if isHedge {
					j.hedged.Store(false)
				} else {
					qMu.Lock()
					delete(inFlight, j.id)
					jobs = append(jobs, j)
					qMu.Unlock()
				}
				continue
			}

			if workerIdx == 0 && cDur > 0 {
				mbps := (float64(len(data)) / MiB) / cDur.Seconds()
				if mbps >= f.opts.FastPathMBps {
					fastPathHit.Store(true)
				}
			}

			if j.done.CompareAndSwap(false, true) {
				if isHedge {
					sr.hedgeWins.Add(1)
				}
				qMu.Lock()
				delete(inFlight, j.id)
				qMu.Unlock()

				sr.mu.Lock()
				if !sr.closed && sr.fatalErr == nil {
					sr.chunks[j.id] = data
					sr.buffered += int64(len(data))
					sr.cond.Broadcast()
				}
				sr.mu.Unlock()
				completed.Add(1)
			}
		}
	}

	for w := 0; w < plan.Workers; w++ {
		sr.wg.Add(1)
		go runWorker(w)
	}
	return sr
}

func fetchRangeChunk(
	ctx context.Context,
	cli *http.Client,
	baseHdr http.Header,
	targetURL string,
	start, end int64,
	etag, lastMod string,
) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	for k, vv := range baseHdr {
		if strings.EqualFold(k, "Range") || strings.EqualFold(k, "Accept-Encoding") {
			continue
		}
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	if etag != "" && !strings.HasPrefix(etag, "W/") {
		req.Header.Set("If-Range", etag)
	} else if lastMod != "" {
		req.Header.Set("If-Range", lastMod)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		return nil, fmt.Errorf("expected 206 Partial Content, got %d", resp.StatusCode)
	}
	want := end - start + 1
	buf := bytes.NewBuffer(make([]byte, 0, want))
	n, err := io.CopyN(buf, resp.Body, want)
	if err != nil {
		return nil, err
	}
	if n != want {
		return nil, fmt.Errorf("short range read: got %d want %d", n, want)
	}
	return buf.Bytes(), nil
}

func (sr *streamingReader) Read(p []byte) (int, error) {
	for {
		if sr.curOff < len(sr.curBuf) {
			n := copy(p, sr.curBuf[sr.curOff:])
			sr.curOff += n
			sr.readBytes += int64(n)
			if sr.curOff >= len(sr.curBuf) {
				sr.curBuf = nil
				sr.curOff = 0
			}
			return n, nil
		}

		sr.mu.Lock()
		for {
			if data, ok := sr.chunks[sr.nextReadID]; ok {
				delete(sr.chunks, sr.nextReadID)
				sr.nextReadID++
				sr.buffered -= int64(len(data))
				sr.cond.Broadcast()
				sr.curBuf = data
				sr.curOff = 0
				sr.mu.Unlock()
				break
			}
			if sr.nextReadID >= sr.totalChunks {
				sr.mu.Unlock()
				return 0, io.EOF
			}
			if sr.fatalErr != nil {
				err := sr.fatalErr
				sr.mu.Unlock()
				return 0, err
			}
			if sr.closed {
				sr.mu.Unlock()
				return 0, errors.New("smartfetch reader closed")
			}
			sr.cond.Wait()
		}
	}
}

func (sr *streamingReader) Close() error {
	sr.closeOnce.Do(func() {
		sr.mu.Lock()
		sr.closed = true
		sr.cond.Broadcast()
		sr.mu.Unlock()
		sr.cancel()
		sr.wg.Wait()

		if sr.f.opts.Telemetry != nil {
			wall := time.Since(sr.startedAt)
			mbps := 0.0
			if wall > 0 {
				mbps = math.Round((float64(sr.readBytes)/MiB)/wall.Seconds()*100) / 100
			}
			sr.f.opts.Telemetry.Emit(telemetry.Record{
				Level:   "info",
				Service: "sing-box.smartfetch",
				Code:    "smartfetch_summary",
				Msg:     "range pull completed",
				Fields: map[string]any{
					"file_bytes":      sr.totalBytes,
					"read_bytes":      sr.readBytes,
					"planned_workers": sr.plan.Workers,
					"chunk_bytes":     sr.plan.ChunkBytes,
					"wall_ms":         wall.Milliseconds(),
					"speed_mbps":      mbps,
					"retries":         sr.retries.Load(),
					"hedge_wins":      sr.hedgeWins.Load(),
				},
			})
		}
	})
	return nil
}
