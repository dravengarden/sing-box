package telemetry

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func TestStoreWriteRateBudgetAndStats(t *testing.T) {
	dir1 := t.TempDir()
	store1, err := Open(dir1, Policy{
		RetainSeconds:    3600,
		RotateSeconds:    600,
		SegmentBytes:     64 * 1024,
		MaxBytes:         256 * 1024,
		ZstdLevel:        3,
		MaxRecordsPerSec: 10,
		MaxBytesPerSec:   1024 * 1024,
	})
	if err != nil {
		t.Fatalf("Open store1: %v", err)
	}
	defer store1.Close()

	// policy.json on disk MUST stay byte-for-byte compatible with Clio (exact 5 keys).
	polRaw, err := os.ReadFile(filepath.Join(dir1, PolicyFileName))
	if err != nil {
		t.Fatalf("read policy.json: %v", err)
	}
	var polMap map[string]any
	if err := json.Unmarshal(polRaw, &polMap); err != nil {
		t.Fatalf("unmarshal policy.json: %v", err)
	}
	if len(polMap) != 5 {
		t.Fatalf("policy.json must have exactly 5 Clio keys, got %v", polMap)
	}

	for i := 0; i < 60; i++ {
		store1.Emit(Record{
			Level:   "info",
			Service: "sing-box.test",
			Code:    "burst",
			Msg:     "burst record",
		})
	}
	store1.Flush()
	st1 := store1.Stats()
	if st1.Written == 0 || st1.Written > 15 {
		t.Fatalf("expected MaxRecordsPerSec=10 to bound burst writes, got %+v", st1)
	}
	if st1.RateLimited == 0 || st1.Dropped < st1.RateLimited || st1.BytesWritten == 0 {
		t.Fatalf("expected rate-limited drops and bytes written, got %+v", st1)
	}

	// Now enforce byte-rate budget (MaxBytesPerSec=400).
	dir2 := t.TempDir()
	store2, err := Open(dir2, Policy{
		RetainSeconds:    3600,
		RotateSeconds:    600,
		SegmentBytes:     64 * 1024,
		MaxBytes:         256 * 1024,
		ZstdLevel:        3,
		MaxRecordsPerSec: 1000,
		MaxBytesPerSec:   400,
	})
	if err != nil {
		t.Fatalf("Open store2: %v", err)
	}
	defer store2.Close()

	for i := 0; i < 60; i++ {
		store2.Emit(Record{
			Level:   "info",
			Service: "sing-box.test",
			Code:    "bytes_burst",
			Msg:     strings.Repeat("a", 80),
		})
	}
	store2.Flush()
	st2 := store2.Stats()
	if st2.BytesWritten == 0 || st2.BytesWritten > 4500 {
		t.Fatalf("expected MaxBytesPerSec=400 to bound written bytes, got %+v", st2)
	}
	if st2.RateLimited == 0 {
		t.Fatalf("expected byte-rate drops, got %+v", st2)
	}
}

func TestLowMaxBytesPerSecAllowsRecordsLargerThanPerSecondRate(t *testing.T) {
	dir := t.TempDir()
	pol := Policy{MaxBytesPerSec: 400, MaxRecordsPerSec: 10}
	s, err := Open(dir, pol)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	// Emit a >600-byte record (larger than MaxBytesPerSec=400). With bounded burst
	// capacity it must succeed instead of being permanently dropped.
	payload := strings.Repeat("x", 650)
	s.Emit(Record{
		Level:   "info",
		Service: "sing-box.tier_sticky",
		Code:    "metric_rollup",
		Msg:     payload,
	})
	s.Flush()
	stats := s.Stats()
	if stats.Written != 1 || stats.BytesWritten < 650 || stats.RateLimited != 0 {
		t.Fatalf("expected 650B record to pass burst bucket at MaxBytesPerSec=400, got %+v", stats)
	}
}
