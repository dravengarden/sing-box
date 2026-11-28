package smartfetch

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestPlanConcurrencyHeuristic(t *testing.T) {
	cases := []struct {
		size      int64
		wantRange bool
		wantW     int
		wantChunk int64
	}{
		{256 * KiB, false, 1, 256 * KiB},
		{2 * MiB, true, 2, 512 * KiB},
		{8 * MiB, true, 4, 1 * MiB},
		{20 * MiB, true, 6, 1 * MiB},
		{100 * MiB, true, 6, 2 * MiB},
	}
	for _, tc := range cases {
		p := PlanConcurrency(tc.size, 6)
		if p.UseRange != tc.wantRange || p.Workers != tc.wantW || p.ChunkBytes != tc.wantChunk {
			t.Fatalf("size=%d: got %+v, want range=%v w=%d chunk=%d", tc.size, p, tc.wantRange, tc.wantW, tc.wantChunk)
		}
	}
}

func TestSmartFetchStreamingWithStallRetryAndTailHedge(t *testing.T) {
	payload := make([]byte, 6*MiB+1337)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	var reqNum atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			w.Header().Set("ETag", `"test-etag-1"`)
			w.WriteHeader(http.StatusOK)
			return
		}
		n := reqNum.Add(1)
		// Fault injection: drop request #2 with 503 and stall request #5 so tail hedging rescues it!
		if n == 2 {
			http.Error(w, "transient loss", http.StatusServiceUnavailable)
			return
		}
		if n == 5 {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(1500 * time.Millisecond):
			}
		}
		w.Header().Set("ETag", `"test-etag-1"`)
		http.ServeContent(w, r, "blob.bin", time.Unix(1700000000, 0), bytes.NewReader(payload))
	}))
	defer srv.Close()

	f := New(Options{
		MaxWorkers:     4,
		MaxWindowBytes: 4 * MiB,
		ChunkTimeout:   800 * time.Millisecond,
		DisableStagger: true,
		FastPathMBps:   10000, // Keep all 4 workers active on loopback test
	})
	cli := &http.Client{Transport: f}

	resp, err := cli.Get(srv.URL + "/blob.bin")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	defer resp.Body.Close()

	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if len(got) != len(payload) {
		t.Fatalf("length mismatch: got %d want %d", len(got), len(payload))
	}
	if gotHash := sha256.Sum256(got); gotHash != wantHash {
		t.Fatalf("SHA-256 mismatch on reassembled stream!")
	}
}
