package tiersticky

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/extension/stormbird/telemetry"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// A collector that does not exist must change nothing for the group: it starts,
// dials, keeps its records and still takes updates in place.
func TestTierStickyWithMissingCollector(t *testing.T) {
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{
		"leaf-a": newFakeOutbound("leaf-a"), "leaf-b": newFakeOutbound("leaf-b"),
	}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	dir := filepath.Join(t.TempDir(), "sb-telemetry")
	parse := func(cooldown string) (options Options) {
		raw := `{"outbounds":["leaf-a","leaf-b"],"probe":{"interval":"1h"},"failover":{"cooldown":"` + cooldown + `"},
			"telemetry":{"dir":` + string(mustJSON(t, dir)) + `,"max_bytes":1048576,"sample_rate":1,
			"otlp":{"endpoint":"unix:///nonexistent/collector.sock","timeout":"5s","max_retry_interval":"1m"}}}`
		if err := json.Unmarshal([]byte(raw), &options); err != nil {
			t.Fatal(err)
		}
		return options
	}
	raw, err := New(ctx, nil, log.NewNOPFactory().Logger(), "proxy", parse("60s"))
	if err != nil {
		t.Fatal(err)
	}
	g := raw.(*Group)
	g.probeFn = func(context.Context, string, N.Dialer) (time.Duration, error) { return time.Millisecond, nil }
	if _, err = os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("New() touched the disk: %v", err)
	}
	scope := adapter.NewScope(ctx, log.NewNOPFactory().Logger())
	for _, stage := range []adapter.StartStage{adapter.StartStateStart, adapter.StartStateStarted} {
		if err = g.Start(stage, scope); err != nil {
			t.Fatalf("a missing collector stopped the start: %v", err)
		}
	}
	defer g.Close()
	conn, err := g.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.test:443"))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.Close()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if stats := g.Snapshot().Telemetry; stats != nil && stats.QueueDepth > 0 && stats.Written > 0 && stats.Dropped == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("records are not kept: %+v", g.Snapshot().Telemetry)
		}
	}
	// The same settings in a new document are other pointers.
	if _, err = g.PrepareUpdate(parse("90s"), mgr.Outbound); err != nil {
		t.Fatalf("an unrelated change needs a reload: %v", err)
	}
}

func TestTierStickyRejectsInvalidCollector(t *testing.T) {
	mgr := &stubOutboundMgr{m: map[string]adapter.Outbound{"leaf-a": newFakeOutbound("leaf-a")}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), mgr)
	valid := telemetry.OTLPOptions{Endpoint: "http://127.0.0.1:4318"}
	for name, options := range map[string]TelemetryOptions{
		"remote endpoint": {Dir: "d", OTLP: &telemetry.OTLPOptions{Endpoint: "http://192.0.2.1:4318"}},
		"no spool":        {OTLP: &valid},
		"tiny spool":      {Dir: "d", MaxBytes: 1024, OTLP: &valid},
	} {
		if _, err := New(ctx, nil, log.NewNOPFactory().Logger(), "proxy", Options{Outbounds: []string{"leaf-a"}, Telemetry: options}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
