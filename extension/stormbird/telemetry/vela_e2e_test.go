//go:build unix

package telemetry

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/json/badoption"
)

// TestVelaEndToEnd delivers to a real `vela serve` with its own directory and
// socket: VELA_BIN=/path/to/vela go test -run TestVelaEndToEnd ./...
// VELA_CONFIG_EXTRA may name a TOML file with the [[streams]] and [[views]] of a
// host. They have to include the view stormbird-egress.
func TestVelaEndToEnd(t *testing.T) {
	binary := os.Getenv("VELA_BIN")
	if binary == "" {
		t.Skip("VELA_BIN is not set")
	}
	root, err := os.MkdirTemp("", "v")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	socket := filepath.Join(root, "s")
	data := filepath.Join(root, "data")
	extra := []byte(`
[[streams]]
service = "sing-box.tier_sticky"
signal = "logs"
max_age = "60d"
max_bytes = "1 GiB"
sync_interval = "0s"

[[views]]
name = "stormbird-egress"
service = "sing-box.tier_sticky"
signal = "logs"
fields = ["service", "level", "event_name", "attributes.group", "attributes.leaf"]
step = "1h"
max_age = "365d"
[views.measures]
"attributes.flows_ok" = []
`)
	if name := os.Getenv("VELA_CONFIG_EXTRA"); name != "" {
		if extra, err = os.ReadFile(name); err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(root, "vela.toml")
	text := fmt.Sprintf("machine = \"test\"\n[server]\nunix_socket = %q\n[storage]\ndata_dir = %q\n[signals.logs]\nenabled = true\n%s", socket, data, extra)
	if err = os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	serve := func() *exec.Cmd {
		command := exec.Command(binary, "serve", "--config", config)
		command.Stdout, command.Stderr = os.Stderr, os.Stderr
		if startErr := command.Start(); startErr != nil {
			t.Fatal(startErr)
		}
		return command
	}
	end := func(command *exec.Cmd, signal syscall.Signal) {
		_ = command.Process.Signal(signal)
		_ = command.Wait()
	}
	healthy := func() bool {
		client := http.Client{Timeout: time.Second, Transport: &http.Transport{
			DisableKeepAlives: true,
			Dial:              func(string, string) (net.Conn, error) { return net.Dial("unix", socket) },
		}}
		response, getErr := client.Get("http://localhost/healthz")
		if getErr != nil {
			return false
		}
		_ = response.Body.Close()
		return response.StatusCode == http.StatusOK
	}
	query := func(sql string) (rows [][]any) {
		output, queryErr := exec.Command(binary, "sql", sql, "--data-dir", data, "--from", "2h", "--json").Output()
		if queryErr != nil {
			t.Fatalf("%s: %v %s", sql, queryErr, output)
		}
		var answer struct {
			Rows     [][]any `json:"rows"`
			Coverage string  `json:"coverage"`
		}
		if queryErr = json.Unmarshal(output, &answer); queryErr != nil || answer.Coverage != "complete" {
			t.Fatalf("%s: %v %s", sql, queryErr, output)
		}
		return answer.Rows
	}
	number := func(value any) int {
		switch v := value.(type) {
		case float64:
			return int(v)
		case string:
			n, _ := strconv.Atoi(v)
			return n
		}
		return -1
	}

	dir := filepath.Join(root, "sb-telemetry")
	store := openSpooled(t, dir, Policy{MaxBytesPerSec: 64 << 20, MaxRecordsPerSec: 100_000}, OTLPOptions{
		Endpoint: "unix://" + socket, Timeout: badoption.Duration(5 * time.Second), MaxRetryInterval: badoption.Duration(200 * time.Millisecond),
	})
	next := 0
	emit := func(count int) {
		for range count {
			store.Emit(Record{
				Service: "sing-box.tier_sticky", Code: "metric_rollup", Msg: "leaf rollup", Level: "info",
				Fields: map[string]any{"n": next, "group": "proxy", "leaf": "leaf-" + strconv.Itoa(next%3), "flows_ok": 2, "rtt": 1.5},
			})
			next++
			if next%500 == 0 {
				store.Flush()
			}
		}
	}
	delivered := func() {
		t.Helper()
		for deadline := time.Now().Add(60 * time.Second); store.Stats().Delivered != uint64(next); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("not delivered: %+v", store.Stats())
			}
		}
	}

	emit(700) // The collector does not exist yet.
	server := serve()
	defer func() { end(server, syscall.SIGKILL) }()
	delivered()
	for round := range 6 { // Ordinary restarts and kills with requests in flight.
		stop := make(chan struct{})
		go func() {
			time.Sleep(time.Duration(5+7*round) * time.Millisecond)
			close(stop)
		}()
		for running := true; running; {
			select {
			case <-stop:
				running = false
			default:
				emit(100)
			}
		}
		end(server, []syscall.Signal{syscall.SIGKILL, syscall.SIGTERM}[round%2])
		emit(300)
		server = serve()
	}
	delivered()

	// A lost answer, made certain: the same file is sent again.
	store.spool.mu.Lock()
	log, err := encodeLogRecord(Record{
		TsMs: uint64(time.Now().UnixMilli()), Service: "sing-box.tier_sticky", Code: "metric_rollup", Msg: "leaf rollup", Level: "info",
		Fields: map[string]any{"n": next, "group": "proxy", "leaf": "leaf-0", "flows_ok": 2, "rtt": 1.5},
	}, store.spool.run+"-repeated")
	store.spool.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	next++
	for range 3 {
		if err = store.spool.collector.Load().send(exportRequest("sb-telemetry", []spooledRecord{{"sing-box.tier_sticky", log}})); err != nil {
			t.Fatal(err)
		}
	}
	if stats := store.Stats(); stats.Dropped != 0 || stats.QueueDepth != 0 {
		t.Fatalf("stats = %+v", stats)
	}

	check := func(when string) {
		t.Helper()
		row := query("SELECT count(*), count(DISTINCT attributes ->> 'log.record.uid'), count(DISTINCT attributes ->> 'n') FROM logs WHERE event_name = 'metric_rollup' AND service = 'sing-box.tier_sticky'")[0]
		if number(row[0]) != next || number(row[1]) != next || number(row[2]) != next {
			t.Errorf("%s: records, uids, numbers = %v, want %d", when, row, next)
		}
		row = query("SELECT sum(records), sum(flows_ok_sum) FROM view_stormbird_egress WHERE event_name = 'metric_rollup'")[0]
		if number(row[0]) != next || number(row[1]) != 2*next {
			t.Errorf("%s: view has %v, want %d and %d", when, row, next, 2*next)
		}
	}
	check("while serving")
	t.Logf("%d records, stats %+v", next, store.Stats())
	sample := query("SELECT * FROM logs LIMIT 1")
	t.Logf("sample %v", sample)
	if !healthy() {
		t.Error("collector is not healthy")
	}
	end(server, syscall.SIGTERM)
	check("after the collector ended")
}
