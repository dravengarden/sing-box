//go:build unix

package telemetry

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/json/badoption"
	"google.golang.org/protobuf/encoding/protowire"
)

const killedWriterEnv = "SPOOL_TEST_KILLED_WRITER_DIR"

func TestMain(m *testing.M) {
	spoolSendInterval = 20 * time.Millisecond
	minRetryInterval = 10 * time.Millisecond
	if dir := os.Getenv(killedWriterEnv); dir != "" {
		s, err := OpenOTLP(dir, Policy{}, OTLPOptions{Endpoint: "unix://" + dir + "/none.sock"})
		if err != nil {
			panic(err)
		}
		emitRange(s, 0, 25)
		s.Flush()
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		select {}
	}
	os.Exit(m.Run())
}

type receivedLog struct {
	service, scope, event, body, severityText string
	timeNano, severity                        uint64
	attributes                                map[string]any
}

// fakeCollector stores requests as Vela does: all copies in stored, and the
// latest of each key in latest.
type fakeCollector struct {
	t        *testing.T
	socket   string
	server   *http.Server
	mu       sync.Mutex
	stored   int
	requests int
	latest   map[string]receivedLog
	order    []string
	// reply decides before storing. Zero stores and answers 200.
	reply func(logs []receivedLog) int
	// after runs once the records are stored, before the answer.
	after func(w http.ResponseWriter)
}

func newFakeCollector(t *testing.T) *fakeCollector {
	dir, err := os.MkdirTemp("", "c") // t.TempDir is too long for a socket.
	if err != nil {
		t.Fatal(err)
	}
	c := &fakeCollector{t: t, socket: filepath.Join(dir, "s"), latest: map[string]receivedLog{}}
	t.Cleanup(func() { c.stop(); _ = os.RemoveAll(dir) })
	return c
}

func (c *fakeCollector) start() *fakeCollector {
	listener, err := net.Listen("unix", c.socket)
	if err != nil {
		c.t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(c.serve)}
	c.server = server
	go func() { _ = server.Serve(listener) }()
	return c
}

func (c *fakeCollector) stop() {
	if c.server != nil {
		_ = c.server.Close()
		c.server = nil
	}
}

func (c *fakeCollector) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	if r.URL.Path != "/v1/logs" || r.Header.Get("Content-Type") != "application/x-protobuf" {
		c.t.Errorf("unexpected request %s %q", r.URL.Path, r.Header.Get("Content-Type"))
	}
	logs := decodeRequest(c.t, body)
	c.mu.Lock()
	c.requests++
	reply, after := c.reply, c.after
	c.mu.Unlock()
	if reply != nil {
		if status := reply(logs); status != 0 {
			w.WriteHeader(status)
			return
		}
	}
	c.mu.Lock()
	for _, log := range logs {
		uid, _ := log.attributes[uidAttribute].(string)
		if uid == "" || log.attributes[keyAttribute] != uid {
			c.t.Errorf("record without a stable uid: %v", log.attributes)
		}
		if _, seen := c.latest[uid]; !seen {
			c.order = append(c.order, uid)
		}
		c.latest[uid] = log
		c.stored++
	}
	c.mu.Unlock()
	if after != nil {
		after(w)
	}
}

func (c *fakeCollector) set(reply func([]receivedLog) int, after func(http.ResponseWriter)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reply, c.after = reply, after
}

// numbers returns the "n" of the distinct records in the order of arrival.
func (c *fakeCollector) numbers() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	numbers := make([]int, 0, len(c.order))
	for _, uid := range c.order {
		numbers = append(numbers, int(c.latest[uid].attributes["n"].(int64)))
	}
	return numbers
}

func (c *fakeCollector) options() OTLPOptions {
	return OTLPOptions{
		Endpoint:         "unix://" + c.socket,
		Timeout:          badoption.Duration(5 * time.Second),
		MaxRetryInterval: badoption.Duration(30 * time.Millisecond),
	}
}

func decodeRequest(t *testing.T, request []byte) (logs []receivedLog) {
	t.Helper()
	fields := func(message []byte, visit func(protowire.Number, []byte)) {
		if err := eachField(message, func(n protowire.Number, kind protowire.Type, value []byte) error {
			if kind == protowire.BytesType {
				value, _ = protowire.ConsumeBytes(value)
			}
			visit(n, value)
			return nil
		}); err != nil {
			t.Errorf("invalid protobuf: %v", err)
		}
	}
	var value func([]byte) any
	pair := func(message []byte) (key string, result any) {
		fields(message, func(n protowire.Number, v []byte) {
			if n == 1 {
				key = string(v)
			} else {
				result = value(v)
			}
		})
		return
	}
	value = func(message []byte) (result any) {
		fields(message, func(n protowire.Number, v []byte) {
			switch n {
			case 1:
				result = string(v)
			case 2:
				b, _ := protowire.ConsumeVarint(v)
				result = b != 0
			case 3:
				i, _ := protowire.ConsumeVarint(v)
				result = int64(i)
			case 4:
				result = math.Float64frombits(binary.LittleEndian.Uint64(v))
			case 5:
				list := []any{}
				fields(v, func(_ protowire.Number, item []byte) { list = append(list, value(item)) })
				result = list
			case 6:
				object := map[string]any{}
				fields(v, func(_ protowire.Number, item []byte) { k, x := pair(item); object[k] = x })
				result = object
			}
		})
		return
	}
	fields(request, func(_ protowire.Number, resourceLogs []byte) {
		var service, scope string
		fields(resourceLogs, func(n protowire.Number, part []byte) {
			if n == 1 {
				fields(part, func(_ protowire.Number, attribute []byte) {
					if key, v := pair(attribute); key == "service.name" {
						service = v.(string)
					}
				})
				return
			}
			fields(part, func(n protowire.Number, item []byte) {
				if n == 1 {
					fields(item, func(_ protowire.Number, name []byte) { scope = string(name) })
					return
				}
				log := receivedLog{service: service, scope: scope, attributes: map[string]any{}}
				fields(item, func(n protowire.Number, v []byte) {
					switch n {
					case 1:
						log.timeNano = binary.LittleEndian.Uint64(v)
					case 2:
						log.severity, _ = protowire.ConsumeVarint(v)
					case 3:
						log.severityText = string(v)
					case 5:
						log.body, _ = value(v).(string)
					case 6:
						k, x := pair(v)
						log.attributes[k] = x
					case 12:
						log.event = string(v)
					}
				})
				logs = append(logs, log)
			})
		})
	})
	return logs
}

func emitRange(s *Store, from, to int) {
	for n := from; n < to; n++ {
		s.Emit(Record{Service: "sing-box.tier_sticky", Code: "flow_sample", Msg: "m", Fields: map[string]any{"n": n}})
	}
}

func openSpooled(t *testing.T, dir string, policy Policy, options OTLPOptions) *Store {
	t.Helper()
	s, err := OpenOTLP(dir, policy, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if done() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func wantRange(t *testing.T, got []int, from, to int) {
	t.Helper()
	want := make([]int, 0, to-from)
	for n := from; n < to; n++ {
		want = append(want, n)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("records = %v, want %d..%d", got, from, to-1)
	}
}

func spoolFiles(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, spoolDirName, "*"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func spoolClosed(dir string) bool {
	spoolsMu.Lock()
	defer spoolsMu.Unlock()
	return spools[filepath.Clean(dir)] == nil
}

func TestSpoolDeliversTheRecordOfTheCopyJob(t *testing.T) {
	c := newFakeCollector(t).start()
	dir := filepath.Join(t.TempDir(), "sb-telemetry")
	s := openSpooled(t, dir, Policy{}, c.options())
	type leaf struct {
		Tag   string   `json:"tag"`
		Score float64  `json:"score"`
		Until *float64 `json:"until"`
	}
	s.Emit(Record{
		TsMs: 1_800_000_000_123, Level: "warning", Service: "sing-box.tier_sticky", Code: "failover_decision",
		TraceID: "abc", Msg: "bad \xff text",
		Fields: map[string]any{
			"whole": 300.0, "part": 0.5, "big": uint64(math.MaxUint64), "yes": true, "text": "<a&b>",
			"none": nil, "leaves": []leaf{{Tag: "x", Score: 1.5}},
		},
	})
	s.Emit(Record{TsMs: 1, Level: "notice", Service: "sing-box.ab_test", Msg: "m"})
	eventually(t, "delivery", func() bool { return s.Stats().Delivered == 2 })

	c.mu.Lock()
	defer c.mu.Unlock()
	first, second := c.latest[c.order[0]], c.latest[c.order[1]]
	delete(first.attributes, uidAttribute)
	delete(first.attributes, keyAttribute)
	want := receivedLog{
		service: "sing-box.tier_sticky", scope: "sb-telemetry", event: "failover_decision", body: "bad \uFFFD text",
		timeNano: 1_800_000_000_123_000_000, severity: 13,
		attributes: map[string]any{
			"whole": int64(300), "part": 0.5, "big": "18446744073709551615", "yes": true, "text": "<a&b>",
			"none": nil, "record.trace_id": "abc",
			"leaves": []any{map[string]any{"tag": "x", "score": 1.5, "until": nil}},
		},
	}
	if !reflect.DeepEqual(first, want) {
		t.Fatalf("record = %#v\nwant %#v", first, want)
	}
	if second.service != "sing-box.ab_test" || second.severity != 9 || second.severityText != "notice" || second.event != "" {
		t.Fatalf("second record = %#v", second)
	}
	if stats := s.Stats(); stats.Dropped != 0 || stats.QueueDepth != 0 || stats.Written != 2 || stats.BytesWritten == 0 {
		t.Fatalf("stats = %+v", stats)
	}
	if left := spoolFiles(t, dir); len(left) != 0 {
		t.Fatalf("acknowledged files stay: %v", left)
	}
}

func TestSpoolKeepsRecordsWhileTheCollectorIsDown(t *testing.T) {
	c := newFakeCollector(t)
	dir := t.TempDir()
	s := openSpooled(t, dir, Policy{}, c.options())
	emitRange(s, 0, 150)
	s.Flush()
	time.Sleep(100 * time.Millisecond) // Several failed attempts.
	if stats := s.Stats(); stats.QueueDepth != 150 || stats.Dropped != 0 || stats.Delivered != 0 {
		t.Fatalf("stats while down = %+v", stats)
	}
	c.start()
	eventually(t, "delivery", func() bool { return s.Stats().Delivered == 150 })
	wantRange(t, c.numbers(), 0, 150)
	if s.Stats().QueueDepth != 0 {
		t.Fatalf("stats = %+v", s.Stats())
	}
}

func TestSpoolSlowCollectorDoesNotDelayWriters(t *testing.T) {
	c := newFakeCollector(t).start()
	block := make(chan struct{})
	c.set(func([]receivedLog) int { <-block; return 0 }, nil)
	s := openSpooled(t, t.TempDir(), Policy{}, c.options())
	emitRange(s, 0, 1)
	eventually(t, "a request in flight", func() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.requests == 1 })

	started := time.Now()
	emitRange(s, 1, 100)
	s.Flush()
	_ = s.Stats()
	if took := time.Since(started); took > time.Second {
		t.Fatalf("a slow collector delayed the writer by %v", took)
	}
	if stats := s.Stats(); stats.Dropped != 0 || stats.QueueDepth != 100 {
		t.Fatalf("stats = %+v", stats)
	}
	started = time.Now()
	_ = s.Close()
	if took := time.Since(started); took > time.Second {
		t.Fatalf("a slow collector delayed Close by %v", took)
	}
	close(block)
	eventually(t, "delivery after Close", func() bool { return len(c.numbers()) == 100 })
	wantRange(t, c.numbers(), 0, 100)
}

func TestSpoolCollectorRestartsAfterStoringABatch(t *testing.T) {
	c := newFakeCollector(t).start()
	var once sync.Once
	c.set(nil, func(w http.ResponseWriter) {
		once.Do(func() { // Stored, but the answer never arrives.
			connection, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = connection.Close()
			}
			go func() {
				c.stop()
				time.Sleep(50 * time.Millisecond)
				c.start()
			}()
		})
	})
	s := openSpooled(t, t.TempDir(), Policy{}, c.options())
	emitRange(s, 0, 40)
	eventually(t, "delivery", func() bool { return s.Stats().Delivered == 40 })
	wantRange(t, c.numbers(), 0, 40)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stored <= 40 {
		t.Fatalf("the test did not repeat a batch: %d stored", c.stored)
	}
}

func TestSpoolDropsTheOldestAtTheCap(t *testing.T) {
	c := newFakeCollector(t)
	dir := t.TempDir()
	policy := Policy{MaxBytes: minOTLPSpoolBytes, MaxBytesPerSec: 64 << 20, MaxRecordsPerSec: 100_000}
	s := openSpooled(t, dir, policy, c.options())
	const total = 2000
	padding := strings.Repeat("x", 2048)
	for n := range total {
		s.Emit(Record{Service: "s", Msg: "m", Fields: map[string]any{"n": n, "padding": padding}})
	}
	s.Flush()
	time.Sleep(50 * time.Millisecond) // An attempt in progress settles its loss.
	stats := s.Stats()
	if stats.Dropped == 0 || stats.RateLimited != 0 || stats.Dropped+uint64(stats.QueueDepth) != total {
		t.Fatalf("stats at the cap = %+v", stats)
	}
	var size int64
	for _, name := range spoolFiles(t, dir) {
		if info, err := os.Stat(name); err == nil {
			size += info.Size()
		}
	}
	if size > minOTLPSpoolBytes {
		t.Fatalf("spool has %d bytes", size)
	}
	c.start()
	eventually(t, "delivery", func() bool { return s.Stats().QueueDepth == 0 })
	stats = s.Stats()
	if stats.Dropped+stats.Delivered != total {
		t.Fatalf("stats = %+v", stats)
	}
	wantRange(t, c.numbers(), int(stats.Dropped), total)
}

func TestSpoolSurvivesAKilledProcess(t *testing.T) {
	c := newFakeCollector(t).start()
	dir := t.TempDir()
	command := exec.Command(os.Args[0])
	command.Env = append(os.Environ(), killedWriterEnv+"="+dir)
	if output, err := command.CombinedOutput(); err == nil || !strings.Contains(err.Error(), "killed") {
		t.Fatalf("writer was not killed: %v %s", err, output)
	}
	files := spoolFiles(t, dir)
	if len(files) == 0 {
		t.Fatal("the killed process left no records")
	}
	// A frame that was being written.
	file, err := os.OpenFile(files[len(files)-1], os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.Write([]byte{200, 0, 0, 0, 1, 2, 3, 4, 5})
	_ = file.Close()

	s := openSpooled(t, dir, Policy{}, c.options())
	emitRange(s, 25, 30)
	eventually(t, "delivery", func() bool { return s.Stats().Delivered == 30 })
	wantRange(t, c.numbers(), 0, 30)
	if stats := s.Stats(); stats.Dropped != 1 || stats.QueueDepth != 0 {
		t.Fatalf("the torn record is not counted: %+v", stats)
	}
}

func TestSpoolIsSharedByOverlappingStores(t *testing.T) {
	c := newFakeCollector(t)
	dir := t.TempDir()
	first := openSpooled(t, dir, Policy{}, c.options())
	emitRange(first, 0, 10)
	first.Flush()
	second := openSpooled(t, dir, Policy{}, c.options())
	emitRange(first, 10, 20)
	first.Flush()
	emitRange(second, 20, 30)
	second.Flush()
	if a, b := first.QueueDepth(), second.QueueDepth(); a != 0 || b != 30 {
		t.Fatalf("spooled records count for %d and %d", a, b)
	}
	_ = first.Close()
	c.start()
	eventually(t, "delivery", func() bool { return second.Stats().Delivered == 30 })
	wantRange(t, c.numbers(), 0, 30)
	c.mu.Lock()
	stored := c.stored
	c.mu.Unlock()
	if stored != 30 {
		t.Fatalf("%d records stored, two senders?", stored)
	}
}

func TestSpoolCloseLeavesRecordsForTheNextStore(t *testing.T) {
	c := newFakeCollector(t)
	dir := t.TempDir()
	s := openSpooled(t, dir, Policy{}, c.options())
	emitRange(s, 0, 10)
	_ = s.Close()
	eventually(t, "the sender to end", func() bool { return spoolClosed(dir) })
	c.start()
	s = openSpooled(t, dir, Policy{}, c.options())
	eventually(t, "delivery", func() bool { return s.Stats().Delivered == 10 })
	wantRange(t, c.numbers(), 0, 10)
}

func TestSpoolRefusals(t *testing.T) {
	poisoned := func(logs []receivedLog) bool {
		for _, log := range logs {
			if log.attributes["n"] == int64(13) {
				return true
			}
		}
		return false
	}
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusInternalServerError} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			c := newFakeCollector(t).start()
			c.set(func(logs []receivedLog) int {
				if poisoned(logs) {
					return status
				}
				return 0
			}, nil)
			s := openSpooled(t, t.TempDir(), Policy{}, c.options())
			emitRange(s, 0, 30)
			eventually(t, "the others to pass", func() bool { return s.Stats().Delivered == 29 })
			if stats := s.Stats(); stats.Dropped != 1 || stats.QueueDepth != 0 {
				t.Fatalf("stats = %+v", stats)
			}
		})
	}
	t.Run("busy", func(t *testing.T) {
		c := newFakeCollector(t).start()
		refusals := 15
		c.set(func([]receivedLog) int {
			if refusals--; refusals >= 0 {
				return http.StatusServiceUnavailable
			}
			return 0
		}, nil)
		s := openSpooled(t, t.TempDir(), Policy{}, c.options())
		emitRange(s, 0, 5)
		eventually(t, "delivery", func() bool { return s.Stats().Delivered == 5 })
		if s.Stats().Dropped != 0 {
			t.Fatalf("stats = %+v", s.Stats())
		}
	})
	t.Run("partial success", func(t *testing.T) {
		if n, err := rejectedRecords([]byte{0x0a, 0x02, 0x08, 0x03}); n != 3 || err != nil {
			t.Fatalf("rejected = %d, %v", n, err)
		}
		if n, err := rejectedRecords(nil); n != 0 || err != nil {
			t.Fatalf("rejected = %d, %v", n, err)
		}
		if _, err := rejectedRecords([]byte{0x0a, 0x09}); err == nil {
			t.Fatal("truncated reply accepted")
		}
	})
}

func TestSpoolWithoutADirectoryOnlyCountsLosses(t *testing.T) {
	c := newFakeCollector(t).start()
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s := openSpooled(t, filepath.Join(file, "below"), Policy{}, c.options())
	emitRange(s, 0, 3)
	s.Flush()
	if stats := s.Stats(); stats.Dropped != 3 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestSpoolLeavesTheLogFsFilesAlone(t *testing.T) {
	c := newFakeCollector(t).start()
	dir := t.TempDir()
	files, err := Open(dir, Policy{})
	if err != nil {
		t.Fatal(err)
	}
	emitRange(files, 0, 3)
	_ = files.Close()
	before, err := os.ReadFile(filepath.Join(dir, ActiveFileName))
	if err != nil {
		t.Fatal(err)
	}
	s := openSpooled(t, dir, Policy{}, c.options())
	emitRange(s, 3, 6)
	eventually(t, "delivery", func() bool { return s.Stats().Delivered == 3 })
	after, err := os.ReadFile(filepath.Join(dir, ActiveFileName))
	if err != nil || string(before) != string(after) {
		t.Fatalf("active.jsonl changed: %v", err)
	}
	wantRange(t, c.numbers(), 3, 6)
}

func TestValidateOTLP(t *testing.T) {
	for _, endpoint := range []string{"unix:///run/vela/ingest.sock", "http://127.0.0.1:4318", "http://[::1]:4318/"} {
		if err := ValidateOTLP(OTLPOptions{Endpoint: endpoint}, 0); err != nil {
			t.Errorf("%s: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{
		"", "/run/vela/ingest.sock", "unix://run/vela.sock", "unix:///", "unix:relative", "http://127.0.0.1",
		"http://10.0.0.1:4318", "http://localhost:4318", "https://127.0.0.1:4318", "http://u:p@127.0.0.1:4318",
		"http://127.0.0.1:4318/other", "http://127.0.0.1:4318?x=1", "unix:///s?x", "unix:///s#x",
		"unix:///" + strings.Repeat("x", maxSocketPath),
	} {
		if ValidateOTLP(OTLPOptions{Endpoint: endpoint}, 0) == nil {
			t.Errorf("%q accepted", endpoint)
		}
	}
	valid := OTLPOptions{Endpoint: "http://127.0.0.1:4318"}
	if ValidateOTLP(valid, minOTLPSpoolBytes-1) == nil {
		t.Error("tiny spool accepted")
	}
	valid.Timeout = -1
	if ValidateOTLP(valid, 0) == nil {
		t.Error("negative timeout accepted")
	}
}
