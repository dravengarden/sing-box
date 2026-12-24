package telemetry

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The spool holds what the collector has not acknowledged. Each file is one
// request: a magic and then frames of length, CRC-32C and payload. It is removed
// after the collector has answered for it, and sent again as it is otherwise.
// Records keep the uid that they have in the file, so a repeat is recognizable.
//
// Files are not synced. They outlive the process, not a power loss.
const (
	spoolDirName   = "otlp-spool"
	spoolSuffix    = ".spool"
	spoolMagic     = "SBSPOOL1"
	spoolFrameHead = 8

	// Attribute values take much more memory in a collector than on the wire.
	spoolBatchBytes   = 256 << 10
	spoolBatchRecords = 1000

	defaultSpoolBytes = 64 << 20
	// A collector that keeps failing with 500 may fail because of one record.
	serverErrorsBeforeSplit = 10
)

// Variables only for tests.
var (
	spoolSendInterval = 2 * time.Second
	minRetryInterval  = 500 * time.Millisecond
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

type spoolFile struct {
	name    string
	bytes   uint64
	records uint64
}

// spool is shared by all open stores of a directory. A reload opens the next
// store before it closes the last one, and two senders would race for the files.
type spool struct {
	dir   string
	scope string
	wake  chan struct{}

	refs int // Guarded by spoolsMu.

	collector atomic.Pointer[collector]
	maxBytes  atomic.Uint64
	// newest is the store that losses in the spool count for, so that each is
	// counted once.
	newest  atomic.Pointer[Store]
	pending atomic.Int64

	mu         sync.Mutex
	recovered  bool
	files      []spoolFile // Complete, oldest first.
	total      uint64
	sending    string
	active     *os.File
	current    spoolFile
	since      time.Time
	run        string
	nextFile   uint64
	nextRecord uint64
	clock      uint64
}

var (
	spoolsMu sync.Mutex
	spools   = make(map[string]*spool)
)

// OpenOTLP starts a store that delivers to a collector through a bounded spool
// below dir. It touches neither disk nor network: whatever is wrong with either
// costs records, which are counted, and never the start of the data plane.
func OpenOTLP(dir string, policy Policy, options OTLPOptions) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("telemetry dir is required")
	}
	if err := ValidateOTLP(options, policy.MaxBytes); err != nil {
		return nil, err
	}
	spoolBytes := policy.MaxBytes
	if spoolBytes == 0 {
		spoolBytes = defaultSpoolBytes
	}
	if err := policy.normalize(); err != nil {
		return nil, err
	}
	target, err := newCollector(options)
	if err != nil {
		return nil, err
	}
	s := newStore(dir, policy)
	s.spool = acquireSpool(filepath.Clean(dir), target, spoolBytes, s)
	go s.runSpool()
	return s, nil
}

// OpenConfigured opens the kind of store that the configuration asks for.
func OpenConfigured(dir string, policy Policy, options *OTLPOptions) (*Store, error) {
	if options != nil {
		return OpenOTLP(dir, policy, *options)
	}
	return Open(dir, policy)
}

func acquireSpool(dir string, target *collector, maxBytes uint64, s *Store) *spool {
	spoolsMu.Lock()
	defer spoolsMu.Unlock()
	p := spools[dir]
	created := p == nil
	if created {
		p = &spool{
			dir:   filepath.Join(dir, spoolDirName),
			scope: filepath.Base(dir),
			wake:  make(chan struct{}, 1),
			run:   newRunID(),
		}
		spools[dir] = p
	}
	p.refs++
	p.collector.Store(target)
	p.maxBytes.Store(maxBytes)
	p.newest.Store(s)
	if created {
		go p.deliver(dir)
	}
	return p
}

func newRunID() string {
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		binary.BigEndian.PutUint64(id[:], uint64(time.Now().UnixNano()))
	}
	return hex.EncodeToString(id[:])
}

func (p *spool) release() {
	spoolsMu.Lock()
	p.refs--
	spoolsMu.Unlock()
	p.signal()
}

func (p *spool) released() bool {
	spoolsMu.Lock()
	defer spoolsMu.Unlock()
	return p.refs == 0
}

func (p *spool) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *spool) lost(records uint64) {
	if records > 0 {
		p.newest.Load().dropped.Add(records)
	}
}

// runSpool is the writer goroutine of a store with a collector.
func (s *Store) runSpool() {
	defer close(s.doneCh)
	defer s.spool.release()
	budget := newWriteBudget(s.policy)
	dir := filepath.Clean(s.dir)
	write := func(rec Record) {
		notifyFollowers(dir, rec)
		size, err := s.spool.append(rec, budget)
		switch {
		case errors.Is(err, errOverBudget):
			s.rateLimited.Add(1)
			s.dropped.Add(1)
		case err != nil:
			s.dropped.Add(1)
		default:
			s.written.Add(1)
			s.bytesWritten.Add(size)
		}
	}
	drain := func() {
		for len(s.ch) > 0 {
			write(<-s.ch)
		}
	}
	for {
		select {
		case rec := <-s.ch:
			write(rec)
		case ack := <-s.flushReq:
			drain()
			close(ack)
		case ack := <-s.rotReq:
			drain()
			ack <- nil
		case <-s.stopCh:
			drain()
			return
		}
	}
}

var errOverBudget = errors.New("telemetry write budget exceeded")

// append adds a record to the current file and returns its size there.
func (p *spool) append(rec Record, budget *writeBudget) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recoverLocked()
	log, err := encodeLogRecord(rec, p.run+"-"+strconv.FormatUint(p.nextRecord, 16))
	p.nextRecord++
	if err != nil {
		return 0, err
	}
	if len(rec.Service) > 255 {
		return 0, errors.New("telemetry service name is too long")
	}
	frame := make([]byte, spoolFrameHead, spoolFrameHead+1+len(rec.Service)+len(log))
	frame = append(frame, byte(len(rec.Service)))
	frame = append(frame, rec.Service...)
	frame = append(frame, log...)
	payload := frame[spoolFrameHead:]
	binary.LittleEndian.PutUint32(frame, uint32(len(payload)))
	binary.LittleEndian.PutUint32(frame[4:], crc32.Checksum(payload, castagnoli))
	size := uint64(len(frame))
	if !budget.allow(size) {
		return 0, errOverBudget
	}
	if err = p.openLocked(); err != nil {
		return 0, err
	}
	if _, err = p.active.Write(frame); err != nil {
		// Readers would stop at a torn frame, so the next record needs a new file.
		_ = p.active.Truncate(int64(p.current.bytes))
		p.sealLocked()
		return 0, err
	}
	p.current.bytes += size
	p.current.records++
	p.total += size
	p.pending.Add(1)
	if p.current.bytes >= spoolBatchBytes || p.current.records >= spoolBatchRecords {
		p.sealLocked()
		p.signal()
	}
	p.evictLocked()
	return size, nil
}

func (p *spool) openLocked() error {
	if p.active != nil {
		return nil
	}
	if err := os.MkdirAll(p.dir, 0o750); err != nil {
		return err
	}
	// Names sort by age, also after the clock went back.
	p.clock = max(p.clock, uint64(time.Now().UnixMilli()))
	name := fmt.Sprintf("%016x-%s-%08x%s", p.clock, p.run, p.nextFile, spoolSuffix)
	file, err := os.OpenFile(filepath.Join(p.dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	p.nextFile++
	if _, err = file.WriteString(spoolMagic); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return err
	}
	p.active = file
	p.current = spoolFile{name: name, bytes: uint64(len(spoolMagic))}
	p.total += p.current.bytes
	p.since = time.Now()
	return nil
}

func (p *spool) sealLocked() {
	if p.active == nil {
		return
	}
	_ = p.active.Close()
	p.active = nil
	p.files = append(p.files, p.current)
}

// evictLocked drops the oldest files over the disk budget. Whether the one that is
// being sent is lost is only known after the attempt.
func (p *spool) evictLocked() {
	for limit := p.maxBytes.Load(); p.total > limit && len(p.files) > 0; {
		if file := p.removeLocked(0); file.name != p.sending {
			p.lost(file.records)
		}
	}
}

func (p *spool) removeLocked(index int) spoolFile {
	file := p.files[index]
	p.files = slices.Delete(p.files, index, index+1)
	p.total -= file.bytes
	p.pending.Add(-int64(file.records))
	_ = os.Remove(filepath.Join(p.dir, file.name))
	return file
}

// recoverLocked takes over the files of earlier processes. A state directory
// belongs to one process at a time.
func (p *spool) recoverLocked() {
	if p.recovered {
		return
	}
	entries, err := os.ReadDir(p.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return // Tried again with the next record or attempt.
	}
	p.recovered = true
	for _, entry := range entries { // Sorted by name, which is by age.
		name := entry.Name()
		if !strings.HasSuffix(name, spoolSuffix) || !entry.Type().IsRegular() {
			continue
		}
		raw, readErr := os.ReadFile(filepath.Join(p.dir, name))
		if readErr != nil {
			p.lost(1)
			continue
		}
		records, whole := parseSpool(raw)
		if !whole {
			p.lost(1) // At least the record that the process was writing.
		}
		if len(records) == 0 {
			_ = os.Remove(filepath.Join(p.dir, name))
			continue
		}
		file := spoolFile{name: name, bytes: uint64(len(raw)), records: uint64(len(records))}
		p.files = append(p.files, file)
		p.total += file.bytes
		p.pending.Add(int64(file.records))
		if clock, parseErr := strconv.ParseUint(strings.SplitN(name, "-", 2)[0], 16, 63); parseErr == nil {
			p.clock = max(p.clock, clock)
		}
	}
	p.evictLocked()
}

// parseSpool returns the records before the first damage.
func parseSpool(raw []byte) (records []spooledRecord, whole bool) {
	raw, found := bytes.CutPrefix(raw, []byte(spoolMagic))
	if !found {
		return nil, false
	}
	for len(raw) > 0 {
		if len(raw) < spoolFrameHead {
			return records, false
		}
		size := uint64(binary.LittleEndian.Uint32(raw))
		sum := binary.LittleEndian.Uint32(raw[4:])
		raw = raw[spoolFrameHead:]
		if size == 0 || size > uint64(len(raw)) || crc32.Checksum(raw[:size], castagnoli) != sum {
			return records, false
		}
		payload := raw[:size]
		raw = raw[size:]
		service := int(payload[0])
		if len(payload) < 1+service {
			return records, false
		}
		records = append(records, spooledRecord{service: string(payload[1 : 1+service]), log: payload[1+service:]})
	}
	return records, true
}

// next returns the oldest file. The current one is due after a moment, or at
// once when no store writes any more.
func (p *spool) next(last bool) (spoolFile, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recoverLocked()
	if len(p.files) == 0 && p.active != nil && (last || time.Since(p.since) >= spoolSendInterval) {
		p.sealLocked()
	}
	if len(p.files) == 0 {
		return spoolFile{}, false
	}
	p.sending = p.files[0].name
	return p.files[0], true
}

// settle ends an attempt and removes the file if the collector answered for it.
func (p *spool) settle(file spoolFile, delivered bool, lost uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sending = ""
	index := slices.IndexFunc(p.files, func(f spoolFile) bool { return f.name == file.name })
	if !delivered {
		if index < 0 { // Evicted during the attempt.
			p.lost(file.records)
		}
		return
	}
	if index >= 0 {
		p.removeLocked(index)
	}
	p.lost(lost)
	p.newest.Load().delivered.Add(file.records - lost)
}

// deliver is the only sender of a spool. It ends when no store is open and
// nothing is left, or the collector does not take what is left.
func (p *spool) deliver(key string) {
	timer := time.NewTimer(spoolSendInterval)
	defer timer.Stop()
	var delay time.Duration
	serverErrors := 0
	for {
		wait := spoolSendInterval
		file, found := p.next(p.released())
		failed := false
		if found {
			target := p.collector.Load()
			lost, err := p.send(target, file, serverErrors >= serverErrorsBeforeSplit)
			p.settle(file, err == nil, lost)
			if err == nil {
				delay, serverErrors = 0, 0
				continue
			}
			failed = true
			delay = min(max(minRetryInterval, delay*2), target.retryLimit)
			wait = delay
			var retry *retryError
			if errors.As(err, &retry) {
				wait = min(max(wait, retry.after), target.retryLimit)
				if retry.status == http.StatusInternalServerError {
					serverErrors++
				}
			}
		}
		if p.end(key, failed) {
			return
		}
		timer.Reset(wait)
		for waiting := true; waiting; {
			select {
			case <-timer.C:
				waiting = false
			case <-p.wake:
				// A full file does not make a failing collector better.
				waiting = failed && !p.released()
			}
		}
	}
}

// end closes a spool that no store uses. The next store finds the files.
func (p *spool) end(key string, failed bool) bool {
	if !p.released() {
		return false
	}
	p.mu.Lock()
	p.sealLocked()
	left := len(p.files)
	p.mu.Unlock()
	if left > 0 && !failed {
		return false
	}
	spoolsMu.Lock()
	defer spoolsMu.Unlock()
	if p.refs > 0 {
		return false
	}
	delete(spools, key)
	p.collector.Load().client.CloseIdleConnections()
	return true
}

// send delivers a file and returns how many of its records are lost for good.
func (p *spool) send(target *collector, file spoolFile, split bool) (uint64, error) {
	raw, err := os.ReadFile(filepath.Join(p.dir, file.name))
	if errors.Is(err, os.ErrNotExist) {
		return file.records, nil
	}
	if err != nil {
		return 0, err
	}
	records, _ := parseSpool(raw)
	lost := file.records - min(file.records, uint64(len(records)))
	refused, err := p.sendRecords(target, records, split)
	return min(file.records, lost+refused), err
}

// sendRecords halves a refused batch until only the records that the collector
// does not take are left out.
func (p *spool) sendRecords(target *collector, records []spooledRecord, split bool) (uint64, error) {
	if len(records) == 0 {
		return 0, nil
	}
	err := target.send(exportRequest(p.scope, records))
	var refused *refusedError
	var retry *retryError
	switch {
	case errors.As(err, &refused):
	case split && errors.As(err, &retry) && retry.status == http.StatusInternalServerError:
	default:
		return 0, err
	}
	if len(records) == 1 {
		return 1, nil
	}
	half := len(records) / 2
	first, err := p.sendRecords(target, records[:half], split)
	if err != nil {
		return 0, err
	}
	second, err := p.sendRecords(target, records[half:], split)
	return first + second, err
}
