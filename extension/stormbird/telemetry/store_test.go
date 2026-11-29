package telemetry

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/service/filemanager"
)

func TestStoreAutoRotateZstdAndPrune(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir, Policy{
		RetainSeconds: 3600,
		RotateSeconds: 600,
		SegmentBytes:  4096,
		MaxBytes:      16384,
		ZstdLevel:     3,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	nowMs := uint64(time.Now().UnixMilli())
	for i := 0; i < 80; i++ {
		store.Emit(Record{
			TsMs:    nowMs + uint64(i*10),
			Level:   "info",
			Service: "sing-box.tier_sticky",
			Code:    "flow_sample",
			Msg:     "tcp flow completed",
			Fields: map[string]any{
				"leaf":          "ovh-jms-s3-a",
				"ttfb_ms":       370 + (i % 50),
				"delivery_kbps": 4800,
				"warm_mux":      true,
				"padding":       strings.Repeat("x", 120),
			},
		})
	}
	store.Flush()
	if err := store.RotateNow(); err != nil {
		t.Fatalf("RotateNow: %v", err)
	}
	if store.Rotations() == 0 {
		t.Fatalf("expected at least 1 rotation")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var zstCount, metaCount int
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".jsonl.zst") {
			zstCount++
		}
		if strings.HasSuffix(e.Name(), ".meta.json") {
			metaCount++
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatalf("read meta: %v", err)
			}
			var meta SegmentMeta
			if err := json.Unmarshal(b, &meta); err != nil {
				t.Fatalf("unmarshal meta: %v", err)
			}
			if meta.Version != 1 || meta.RecordCount == 0 || meta.CompressedBytes == 0 {
				t.Fatalf("invalid meta: %+v", meta)
			}
		}
	}
	if zstCount == 0 || zstCount != metaCount {
		t.Fatalf("expected matching zst/meta pairs, got zst=%d meta=%d", zstCount, metaCount)
	}

	// Verify real `clio` CLI interoperability when available on the host.
	if clioBin, err := exec.LookPath("clio"); err == nil {
		out, err := exec.Command(clioBin, "stats", "--dir", dir, "--json").CombinedOutput()
		if err != nil {
			t.Fatalf("clio stats failed: %v\n%s", err, string(out))
		}
		if !strings.Contains(string(out), `"total_records_in_cold"`) {
			t.Fatalf("unexpected clio stats output: %s", string(out))
		}
		aggOut, err := exec.Command(clioBin, "agg", "--dir", dir, "--group-by", "service,level", "--metric-field", "ttfb_ms", "--json").CombinedOutput()
		if err != nil {
			t.Fatalf("clio agg failed: %v\n%s", err, string(aggOut))
		}
		if !strings.Contains(string(aggOut), "sing-box.tier_sticky") {
			t.Fatalf("clio agg missing service: %s", string(aggOut))
		}
	}
}

func TestResolveDirBasePathAndTraversal(t *testing.T) {
	base := filepath.Join(t.TempDir(), "Application Support", "Stormbird")
	ctx := filemanager.WithDefault(context.Background(), base, base, 0, 0)

	got, err := ResolveDir(ctx, "sb-telemetry")
	if err != nil {
		t.Fatalf("ResolveDir relative: %v", err)
	}
	want := filepath.Join(base, "sb-telemetry")
	if got != want {
		t.Fatalf("ResolveDir=%q want %q", got, want)
	}
	// Must not create the directory during resolution.
	if _, statErr := os.Stat(got); !os.IsNotExist(statErr) {
		t.Fatalf("ResolveDir must not touch disk, statErr=%v", statErr)
	}

	for _, bad := range []string{"", "   ", ".", "..", "../escape", "sub/../../escape", "/var/lib/../etc"} {
		if _, err := ResolveDir(ctx, bad); err == nil {
			t.Fatalf("expected error for unsafe dir %q", bad)
		}
	}
}
