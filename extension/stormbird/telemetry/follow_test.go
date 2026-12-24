package telemetry

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing/common/json/badoption"
)

// A follower does not depend on the collector, the budgets or one store.
func TestFollowerSeesRecordsWithoutACollector(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sb-telemetry")
	follower := Follow(dir+"/", 3, func(rec Record) bool { return rec.Code == "probe_result" })
	t.Cleanup(follower.Close)
	other := Follow(dir+"-other", 3, func(Record) bool { return true })
	t.Cleanup(other.Close)
	read := func(want int, wantComplete bool) {
		t.Helper()
		if records, complete := follower.Read(); len(records) != want || complete != wantComplete {
			t.Fatalf("read %d records, complete %v; want %d, %v", len(records), complete, want, wantComplete)
		}
	}
	options := OTLPOptions{
		Endpoint: "unix:///nonexistent/collector.sock", Timeout: badoption.Duration(time.Second), MaxRetryInterval: badoption.Duration(time.Second),
	}
	probes := func(count int) {
		store, err := OpenOTLP(dir, Policy{MaxRecordsPerSec: 1}, options)
		if err != nil {
			t.Fatal(err)
		}
		for range count {
			store.Emit(Record{Code: "flow_sample"})
			store.Emit(Record{Code: "probe_result", Fields: map[string]any{"ok": true}})
		}
		_ = store.Close()
	}
	read(0, true)
	probes(2)
	probes(1) // The next store of the same directory.
	read(3, true)
	read(0, true)
	probes(4)
	read(3, false)
	read(0, true)
	if records, _ := other.Read(); len(records) != 0 {
		t.Fatalf("records of another directory: %v", records)
	}
	follower.Close()
	probes(1)
	read(0, true)
}
