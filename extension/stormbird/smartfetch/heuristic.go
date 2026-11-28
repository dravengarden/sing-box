// Package smartfetch implements a zero-MITM, file-size-heuristic, adaptive
// multi-connection HTTP/HTTPS Range downloader with dynamic work-stealing,
// per-chunk timeout retries, tail speculative hedging, bounded-memory ordered
// streaming, and Clio-compatible telemetry.
package smartfetch

import "time"

const (
	KiB = 1024
	MiB = 1024 * 1024

	DefaultMaxWorkers     = 6
	DefaultMaxWindowBytes = 16 * MiB
	DefaultChunkTimeout   = 10 * time.Second
)

// TransferPlan describes the heuristically chosen concurrency and chunking
// geometry for a given file size.
type TransferPlan struct {
	UseRange   bool
	Workers    int
	ChunkBytes int64
	StaggerMin time.Duration
	StaggerMax time.Duration
}

// PlanConcurrency dynamically selects worker concurrency and chunk size from
// file size while enforcing strict GFW-hygiene ceilings (never bursting >6
// simultaneous connections and always staggering worker ramp-up).
func PlanConcurrency(contentLength int64, maxWorkers int) TransferPlan {
	if maxWorkers <= 0 {
		maxWorkers = DefaultMaxWorkers
	}
	if maxWorkers > 8 {
		maxWorkers = 8
	}
	if contentLength < 1*MiB {
		return TransferPlan{
			UseRange:   false,
			Workers:    1,
			ChunkBytes: contentLength,
		}
	}
	var plan TransferPlan
	switch {
	case contentLength < 4*MiB:
		plan = TransferPlan{
			UseRange:   true,
			Workers:    2,
			ChunkBytes: 512 * KiB,
			StaggerMin: 100 * time.Millisecond,
			StaggerMax: 220 * time.Millisecond,
		}
	case contentLength < 12*MiB:
		plan = TransferPlan{
			UseRange:   true,
			Workers:    4,
			ChunkBytes: 1 * MiB,
			StaggerMin: 120 * time.Millisecond,
			StaggerMax: 260 * time.Millisecond,
		}
	case contentLength < 64*MiB:
		plan = TransferPlan{
			UseRange:   true,
			Workers:    6,
			ChunkBytes: 1 * MiB,
			StaggerMin: 120 * time.Millisecond,
			StaggerMax: 280 * time.Millisecond,
		}
	default:
		plan = TransferPlan{
			UseRange:   true,
			Workers:    6,
			ChunkBytes: 2 * MiB,
			StaggerMin: 140 * time.Millisecond,
			StaggerMax: 300 * time.Millisecond,
		}
	}
	if plan.Workers > maxWorkers {
		plan.Workers = maxWorkers
	}
	// Never allocate more workers than chunks.
	chunks := int((contentLength + plan.ChunkBytes - 1) / plan.ChunkBytes)
	if chunks < plan.Workers {
		plan.Workers = max(1, chunks)
	}
	if plan.Workers <= 1 {
		plan.UseRange = false
	}
	return plan
}
