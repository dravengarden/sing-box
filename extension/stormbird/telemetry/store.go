// Package telemetry records what the outbound groups decide and measure, with
// bounded non-blocking writes so proxy traffic is never stalled by disk or
// network I/O. A store either delivers to an OTLP collector on this host through
// a bounded spool (OpenOTLP), or, on a device without a collector, writes a
// Clio-compatible (LogFs / record-v1) append-only local NDJSON + zstd segmented
// store with automatic in-process rotation, sidecar metadata for
// zero-decompression pruning (Open).
package telemetry

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/sagernet/sing/service/filemanager"
)

const (
	ActiveFileName = "active.jsonl"
	PolicyFileName = "policy.json"

	defaultRetainSeconds    = 14 * 24 * 3600 // 14 days
	defaultRotateSeconds    = 6 * 3600       // 6 hours
	defaultSegmentBytes     = 8 * 1024 * 1024
	defaultMaxBytes         = 256 * 1024 * 1024
	defaultZstdLevel        = 3
	defaultQueueSize        = 4096
	defaultMaxBytesPerSec   = 256 * 1024
	defaultMaxRecordsPerSec = 200
)

// Record matches Clio contracts/record-v1.json byte-for-byte.
type Record struct {
	TsMs    uint64         `json:"ts_ms"`
	ID      string         `json:"id,omitempty"`
	Level   string         `json:"level"`
	Service string         `json:"service"`
	Code    string         `json:"code,omitempty"`
	TraceID string         `json:"trace_id,omitempty"`
	Msg     string         `json:"msg"`
	Fields  map[string]any `json:"fields,omitempty"`
}

// Policy configures Clio clio-fs retention/rotation plus in-process write-rate
// budgets. MaxBytesPerSec and MaxRecordsPerSec are intentionally excluded from
// policy.json so on-disk Clio policy files remain byte-for-byte compatible.
type Policy struct {
	RetainSeconds    uint64 `json:"retain_seconds"`
	RotateSeconds    uint64 `json:"rotate_seconds"`
	SegmentBytes     uint64 `json:"segment_bytes"`
	MaxBytes         uint64 `json:"max_bytes"`
	ZstdLevel        int    `json:"zstd_level"`
	MaxBytesPerSec   uint64 `json:"-"`
	MaxRecordsPerSec uint64 `json:"-"`
}

// StoreStats reports bounded writer-health counters for metrics and diagnostics.
type StoreStats struct {
	Dropped      uint64 `json:"dropped"`
	RateLimited  uint64 `json:"rate_limited"`
	Written      uint64 `json:"written"`
	BytesWritten uint64 `json:"bytes_written"`
	// QueueDepth includes the records that a collector has not acknowledged.
	QueueDepth int    `json:"queue_depth"`
	Rotations  uint64 `json:"rotations"`
	// Delivered counts records that a collector has acknowledged.
	Delivered uint64 `json:"delivered,omitempty"`
}

// SegmentMeta matches Clio clio-fs SegmentMeta sidecar byte-for-byte.
type SegmentMeta struct {
	Version         uint8             `json:"version"`
	File            string            `json:"file"`
	MinTsMs         uint64            `json:"min_ts_ms"`
	MaxTsMs         uint64            `json:"max_ts_ms"`
	RecordCount     uint64            `json:"record_count"`
	RawBytes        uint64            `json:"raw_bytes"`
	CompressedBytes uint64            `json:"compressed_bytes"`
	LevelCounts     map[string]uint64 `json:"level_counts"`
	Services        []string          `json:"services"`
}

func (p *Policy) normalize() error {
	if p.RetainSeconds == 0 {
		p.RetainSeconds = defaultRetainSeconds
	}
	if p.RotateSeconds == 0 {
		p.RotateSeconds = defaultRotateSeconds
	}
	if p.SegmentBytes == 0 {
		p.SegmentBytes = defaultSegmentBytes
	}
	if p.MaxBytes == 0 {
		p.MaxBytes = defaultMaxBytes
	}
	if p.ZstdLevel == 0 {
		p.ZstdLevel = defaultZstdLevel
	}
	if p.MaxBytesPerSec == 0 {
		p.MaxBytesPerSec = defaultMaxBytesPerSec
	}
	if p.MaxRecordsPerSec == 0 {
		p.MaxRecordsPerSec = defaultMaxRecordsPerSec
	}
	if p.RetainSeconds < 60 {
		return errors.New("telemetry retain_seconds must be >= 60")
	}
	if p.RotateSeconds > p.RetainSeconds {
		p.RotateSeconds = p.RetainSeconds
	}
	if p.SegmentBytes < 4096 {
		return errors.New("telemetry segment_bytes must be >= 4096")
	}
	if p.MaxBytes < p.SegmentBytes*2 {
		p.MaxBytes = p.SegmentBytes * 2
	}
	if p.ZstdLevel < 1 || p.ZstdLevel > 19 {
		return errors.New("telemetry zstd_level must be in 1..19")
	}
	return nil
}

// Store is a concurrency-safe, non-blocking Clio LogFs writer and auto-rotator.
type Store struct {
	dir    string
	policy Policy

	ch       chan Record
	flushReq chan chan struct{}
	rotReq   chan chan error
	stopCh   chan struct{}
	doneCh   chan struct{}

	dropped      atomic.Uint64
	rateLimited  atomic.Uint64
	written      atomic.Uint64
	bytesWritten atomic.Uint64
	rotations    atomic.Uint64
	delivered    atomic.Uint64
	closeOnce    sync.Once

	spool *spool // Only with a collector.
}

// ValidatePolicy checks a telemetry retention/rotation policy without touching
// the filesystem.
func ValidatePolicy(policy Policy) error {
	return policy.normalize()
}

// ResolveDir validates a telemetry directory path without creating it on disk.
// Any parent-directory traversal segment ("..") is rejected. Relative paths are
// resolved safely against the sing-box filemanager base path (supporting paths
// with spaces such as macOS Application Support). Absolute paths are preserved
// for backward compatibility.
func ResolveDir(ctx context.Context, rawDir string) (string, error) {
	trimmed := strings.TrimSpace(rawDir)
	if trimmed == "" {
		return "", errors.New("telemetry dir is required")
	}
	normalizedSlash := strings.ReplaceAll(trimmed, "\\", "/")
	for _, part := range strings.Split(normalizedSlash, "/") {
		if part == ".." {
			return "", errors.New("telemetry dir must not contain parent traversal")
		}
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", errors.New("telemetry dir must name a confined subdirectory")
	}
	if filepath.IsAbs(cleaned) {
		return cleaned, nil
	}
	if ctx == nil {
		return cleaned, nil
	}
	resolved := filepath.Clean(filemanager.BasePath(ctx, cleaned))
	base := filepath.Clean(filemanager.BasePath(ctx, "."))
	if rel, err := filepath.Rel(base, resolved); err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("telemetry dir escapes state base directory")
	}
	return resolved, nil
}

// Open initializes a Clio-compatible segmented telemetry directory and starts
// its single background writer/rotator goroutine.
func Open(dir string, policy Policy) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("telemetry dir is required")
	}
	if err := policy.normalize(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	if err := writePolicyAtomic(dir, policy); err != nil {
		return nil, err
	}
	s := newStore(dir, policy)
	go s.run()
	return s, nil
}

func newStore(dir string, policy Policy) *Store {
	return &Store{
		dir:      dir,
		policy:   policy,
		ch:       make(chan Record, defaultQueueSize),
		flushReq: make(chan chan struct{}, 1),
		rotReq:   make(chan chan error, 1),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
}

func writePolicyAtomic(dir string, policy Policy) error {
	b, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.%d.tmp", PolicyFileName, os.Getpid()))
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, PolicyFileName))
}

// Emit enqueues a record without ever blocking the caller. If the bounded
// queue is full, the record is dropped and Dropped() is incremented.
func (s *Store) Emit(rec Record) {
	if s == nil {
		return
	}
	if rec.TsMs == 0 {
		rec.TsMs = uint64(time.Now().UnixMilli())
	}
	if rec.Level == "" {
		rec.Level = "info"
	}
	if rec.Service == "" {
		rec.Service = "sing-box"
	}
	select {
	case s.ch <- rec:
	default:
		s.dropped.Add(1)
	}
}

// Dropped returns the number of records dropped due to disk/queue backpressure.
func (s *Store) Dropped() uint64 {
	if s == nil {
		return 0
	}
	return s.dropped.Load()
}

// Written returns the number of records persisted to disk, in the spool too.
func (s *Store) Written() uint64 {
	if s == nil {
		return 0
	}
	return s.written.Load()
}

// RateLimited returns the number of records dropped due to write-rate budgets.
func (s *Store) RateLimited() uint64 {
	if s == nil {
		return 0
	}
	return s.rateLimited.Load()
}

// BytesWritten returns the total raw bytes written to active.jsonl or the spool.
func (s *Store) BytesWritten() uint64 {
	if s == nil {
		return 0
	}
	return s.bytesWritten.Load()
}

// QueueDepth returns the current number of records waiting to be written or, with
// a collector, to be acknowledged.
func (s *Store) QueueDepth() int {
	if s == nil {
		return 0
	}
	depth := len(s.ch)
	if s.spool != nil && s.spool.newest.Load() == s {
		depth += int(s.spool.pending.Load())
	}
	return depth
}

// Rotations returns the number of completed zstd cold segment rotations.
func (s *Store) Rotations() uint64 {
	if s == nil {
		return 0
	}
	return s.rotations.Load()
}

// Stats returns a point-in-time snapshot of telemetry writer health.
func (s *Store) Stats() StoreStats {
	if s == nil {
		return StoreStats{}
	}
	return StoreStats{
		Dropped:      s.dropped.Load(),
		RateLimited:  s.rateLimited.Load(),
		Written:      s.written.Load(),
		BytesWritten: s.bytesWritten.Load(),
		QueueDepth:   s.QueueDepth(),
		Rotations:    s.rotations.Load(),
		Delivered:    s.delivered.Load(),
	}
}

// Flush waits briefly for queued records to reach the disk.
func (s *Store) Flush() {
	if s == nil {
		return
	}
	ack := make(chan struct{})
	select {
	case s.flushReq <- ack:
	case <-s.doneCh:
		return
	}
	select {
	case <-ack:
	case <-s.doneCh:
	case <-time.After(2 * time.Second):
	}
}

// RotateNow forces an immediate rotation + retention prune (useful for tests/maintenance).
func (s *Store) RotateNow() error {
	if s == nil {
		return nil
	}
	ack := make(chan error, 1)
	select {
	case s.rotReq <- ack:
	case <-s.doneCh:
		return nil
	}
	select {
	case err := <-ack:
		return err
	case <-s.doneCh:
		return nil
	case <-time.After(5 * time.Second):
		return errors.New("telemetry rotate timeout")
	}
}

// Close flushes pending records and stops the writer goroutine promptly.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		close(s.stopCh)
	})
	select {
	case <-s.doneCh:
	case <-time.After(2 * time.Second):
	}
	return nil
}

// writeBudget is the token bucket for the write rate of one store.
type writeBudget struct {
	policy     Policy
	recBurst   float64
	byteBurst  float64
	recTokens  float64
	byteTokens float64
	lastRefill time.Time
}

func newWriteBudget(policy Policy) *writeBudget {
	const minByteBucketBurst uint64 = 4 * 1024
	recBurst := float64(max(policy.MaxRecordsPerSec, 1))
	byteBurst := float64(max(policy.MaxBytesPerSec, minByteBucketBurst))
	return &writeBudget{
		policy: policy, recBurst: recBurst, byteBurst: byteBurst,
		recTokens: recBurst, byteTokens: byteBurst, lastRefill: time.Now(),
	}
}

func (b *writeBudget) allow(recBytes uint64) bool {
	now := time.Now()
	if elapsed := now.Sub(b.lastRefill).Seconds(); elapsed > 0 {
		b.recTokens = min(b.recBurst, b.recTokens+elapsed*float64(b.policy.MaxRecordsPerSec))
		b.byteTokens = min(b.byteBurst, b.byteTokens+elapsed*float64(b.policy.MaxBytesPerSec))
		b.lastRefill = now
	}
	if b.recTokens < 1.0 || b.byteTokens < float64(recBytes) {
		return false
	}
	b.recTokens -= 1.0
	b.byteTokens -= float64(recBytes)
	return true
}

func (s *Store) run() {
	defer close(s.doneCh)

	budget := newWriteBudget(s.policy)
	var (
		file           *os.File
		writer         *bufio.Writer
		activeBytes    uint64
		pendingRecords uint64
		pendingBytes   uint64
		activeOpened   time.Time
	)

	openActive := func() error {
		if file != nil {
			return nil
		}
		p := filepath.Join(s.dir, ActiveFileName)
		f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return err
		}
		file = f
		writer = bufio.NewWriterSize(f, 16*1024)
		activeBytes = uint64(info.Size())
		activeOpened = time.Now()
		return nil
	}

	flushActive := func() error {
		if writer == nil {
			return nil
		}
		err := writer.Flush()
		if err != nil {
			if pendingRecords > 0 {
				s.dropped.Add(pendingRecords)
			}
			pendingRecords = 0
			pendingBytes = 0
			writer = nil
			if file != nil {
				_ = file.Close()
				file = nil
			}
			return err
		}
		if pendingRecords > 0 {
			s.written.Add(pendingRecords)
			s.bytesWritten.Add(pendingBytes)
			activeBytes += pendingBytes
			pendingRecords = 0
			pendingBytes = 0
		}
		return nil
	}

	closeActive := func() {
		_ = flushActive()
		writer = nil
		if file != nil {
			_ = file.Close()
			file = nil
		}
	}

	rotate := func() error {
		closeActive()
		rotated, err := rotateActiveFile(s.dir, s.policy)
		if err == nil && rotated {
			s.rotations.Add(1)
		}
		pruneErr := pruneSegments(s.dir, s.policy, time.Now())
		if err != nil {
			return err
		}
		return pruneErr
	}

	writeRec := func(rec Record) {
		b, err := json.Marshal(rec)
		if err != nil {
			s.dropped.Add(1)
			return
		}
		b = append(b, '\n')
		if !budget.allow(uint64(len(b))) {
			s.rateLimited.Add(1)
			s.dropped.Add(1)
			return
		}
		if err := openActive(); err != nil {
			s.dropped.Add(1)
			return
		}
		if _, err := writer.Write(b); err != nil {
			s.dropped.Add(pendingRecords + 1)
			pendingRecords = 0
			pendingBytes = 0
			writer = nil
			if file != nil {
				_ = file.Close()
				file = nil
			}
			return
		}
		pendingRecords++
		pendingBytes += uint64(len(b))
		if activeBytes+pendingBytes >= s.policy.SegmentBytes {
			_ = rotate()
		}
	}

	flushTicker := time.NewTicker(2 * time.Second)
	defer flushTicker.Stop()
	maintTicker := time.NewTicker(time.Minute)
	defer maintTicker.Stop()

	for {
		select {
		case rec := <-s.ch:
			writeRec(rec)
		case ack := <-s.flushReq:
			for len(s.ch) > 0 {
				writeRec(<-s.ch)
			}
			_ = flushActive()
			close(ack)
		case ack := <-s.rotReq:
			for len(s.ch) > 0 {
				writeRec(<-s.ch)
			}
			ack <- rotate()
		case <-flushTicker.C:
			_ = flushActive()
		case <-maintTicker.C:
			if activeBytes+pendingBytes > 0 && time.Since(activeOpened) >= time.Duration(s.policy.RotateSeconds)*time.Second {
				_ = rotate()
			} else {
				_ = pruneSegments(s.dir, s.policy, time.Now())
			}
		case <-s.stopCh:
			for len(s.ch) > 0 {
				writeRec(<-s.ch)
			}
			closeActive()
			return
		}
	}
}

func rotateActiveFile(dir string, policy Policy) (bool, error) {
	activePath := filepath.Join(dir, ActiveFileName)
	info, err := os.Stat(activePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.Size() == 0 {
		return false, nil
	}

	nowMs := uint64(time.Now().UnixMilli())
	staged := filepath.Join(dir, fmt.Sprintf(".active-%d-%d.staged", nowMs, os.Getpid()))
	if err := os.Rename(activePath, staged); err != nil {
		return false, err
	}
	defer func() { _ = os.Remove(staged) }()

	tmpZst := filepath.Join(dir, fmt.Sprintf(".seg-%d-%d.jsonl.zst.tmp", nowMs, os.Getpid()))
	defer func() { _ = os.Remove(tmpZst) }()

	inFile, err := os.Open(staged)
	if err != nil {
		return false, err
	}
	defer inFile.Close()

	outFile, err := os.OpenFile(tmpZst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return false, err
	}
	enc, err := zstd.NewWriter(outFile, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(policy.ZstdLevel)))
	if err != nil {
		_ = outFile.Close()
		return false, err
	}

	var (
		minTs       uint64 = ^uint64(0)
		maxTs       uint64
		count       uint64
		rawBytes    uint64
		levelCounts = make(map[string]uint64)
		serviceSet  = make(map[string]struct{})
	)

	scanner := bufio.NewScanner(inFile)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec Record
		if json.Unmarshal(line, &rec) == nil {
			if rec.TsMs < minTs {
				minTs = rec.TsMs
			}
			if rec.TsMs > maxTs {
				maxTs = rec.TsMs
			}
			count++
			if rec.Level != "" {
				levelCounts[rec.Level]++
			}
			if rec.Service != "" {
				serviceSet[rec.Service] = struct{}{}
			}
		}
		if _, err := enc.Write(line); err != nil {
			_ = enc.Close()
			_ = outFile.Close()
			return false, err
		}
		if _, err := enc.Write([]byte{'\n'}); err != nil {
			_ = enc.Close()
			_ = outFile.Close()
			return false, err
		}
		rawBytes += uint64(len(line) + 1)
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		_ = enc.Close()
		_ = outFile.Close()
		return false, err
	}
	if err := enc.Close(); err != nil {
		_ = outFile.Close()
		return false, err
	}
	if err := outFile.Close(); err != nil {
		return false, err
	}
	if count == 0 {
		return false, nil
	}
	if minTs == ^uint64(0) {
		minTs = nowMs
		maxTs = nowMs
	}

	zstInfo, err := os.Stat(tmpZst)
	if err != nil {
		return false, err
	}

	services := make([]string, 0, len(serviceSet))
	for svc := range serviceSet {
		services = append(services, svc)
	}
	slices.Sort(services)

	var base string
	for seq := 0; seq < 10000; seq++ {
		cand := fmt.Sprintf("seg-%016d-%016d-%04d", minTs, maxTs, seq)
		if _, err := os.Stat(filepath.Join(dir, cand+".jsonl.zst")); errors.Is(err, os.ErrNotExist) {
			base = cand
			break
		}
	}
	if base == "" {
		return false, errors.New("exhausted segment sequence")
	}

	finalZstName := base + ".jsonl.zst"
	finalZst := filepath.Join(dir, finalZstName)
	finalMeta := filepath.Join(dir, base+".meta.json")
	tmpMeta := filepath.Join(dir, fmt.Sprintf(".%s.%d.meta.tmp", base, os.Getpid()))

	meta := SegmentMeta{
		Version:         1,
		File:            finalZstName,
		MinTsMs:         minTs,
		MaxTsMs:         maxTs,
		RecordCount:     count,
		RawBytes:        rawBytes,
		CompressedBytes: uint64(zstInfo.Size()),
		LevelCounts:     levelCounts,
		Services:        services,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return false, err
	}
	metaBytes = append(metaBytes, '\n')
	if err := os.WriteFile(tmpMeta, metaBytes, 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmpZst, finalZst); err != nil {
		_ = os.Remove(tmpMeta)
		return false, err
	}
	if err := os.Rename(tmpMeta, finalMeta); err != nil {
		_ = os.Remove(tmpMeta)
		return false, err
	}
	return true, nil
}

type segEntry struct {
	zstPath  string
	metaPath string
	maxTsMs  uint64
	size     uint64
}

func pruneSegments(dir string, policy Policy, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var segs []segEntry
	var totalBytes uint64

	if info, err := os.Stat(filepath.Join(dir, ActiveFileName)); err == nil {
		totalBytes += uint64(info.Size())
	}

	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "seg-") || !strings.HasSuffix(name, ".jsonl.zst") {
			continue
		}
		base := strings.TrimSuffix(name, ".jsonl.zst")
		zstPath := filepath.Join(dir, name)
		metaPath := filepath.Join(dir, base+".meta.json")
		var sz uint64
		if info, err := e.Info(); err == nil {
			sz += uint64(info.Size())
		}
		var maxTs uint64
		if mb, err := os.ReadFile(metaPath); err == nil {
			sz += uint64(len(mb))
			var meta SegmentMeta
			if json.Unmarshal(mb, &meta) == nil {
				maxTs = meta.MaxTsMs
			}
		}
		totalBytes += sz
		segs = append(segs, segEntry{
			zstPath:  zstPath,
			metaPath: metaPath,
			maxTsMs:  maxTs,
			size:     sz,
		})
	}

	// Sort oldest first.
	sort.Slice(segs, func(i, j int) bool {
		if segs[i].maxTsMs != segs[j].maxTsMs {
			return segs[i].maxTsMs < segs[j].maxTsMs
		}
		return segs[i].zstPath < segs[j].zstPath
	})

	cutoffMs := uint64(max(0, now.Add(-time.Duration(policy.RetainSeconds)*time.Second).UnixMilli()))
	for _, seg := range segs {
		expired := seg.maxTsMs > 0 && seg.maxTsMs < cutoffMs
		overBudget := totalBytes > policy.MaxBytes
		if !expired && !overBudget {
			continue
		}
		_ = os.Remove(seg.zstPath)
		_ = os.Remove(seg.metaPath)
		if totalBytes >= seg.size {
			totalBytes -= seg.size
		} else {
			totalBytes = 0
		}
	}
	return nil
}
