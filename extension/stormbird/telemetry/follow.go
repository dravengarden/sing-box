package telemetry

import (
	"path/filepath"
	"slices"
	"sync"
)

// A Follower receives, inside this process, the records of stores that deliver
// to a collector. Their files are gone once the collector has them, so there is
// nothing to tail as there is with a store that keeps files.
type Follower struct {
	dir   string
	keep  func(Record) bool
	limit int

	mu      sync.Mutex
	records []Record
	missed  bool
}

var (
	followersMu sync.RWMutex
	followers   = make(map[string][]*Follower)
)

// Follow collects the records that keep accepts from every store with a
// collector that is or will be open for dir, whether or not they fit the write
// budgets or reach the collector. keep runs on the stores' writer goroutines, and
// neither it nor the reader may change a record. Records queued before the call
// may be included.
func Follow(dir string, limit int, keep func(Record) bool) *Follower {
	f := &Follower{dir: filepath.Clean(dir), keep: keep, limit: limit}
	followersMu.Lock()
	defer followersMu.Unlock()
	followers[f.dir] = append(followers[f.dir], f)
	return f
}

// Read returns the records since the last call. complete is false when more than
// the limit arrived in between; the ones beyond it are lost.
func (f *Follower) Read() (records []Record, complete bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	records, complete = f.records, !f.missed
	f.records, f.missed = nil, false
	return records, complete
}

func (f *Follower) Close() {
	followersMu.Lock()
	defer followersMu.Unlock()
	rest := slices.DeleteFunc(slices.Clone(followers[f.dir]), func(other *Follower) bool { return other == f })
	if len(rest) == 0 {
		delete(followers, f.dir)
	} else {
		followers[f.dir] = rest
	}
}

func notifyFollowers(dir string, rec Record) {
	followersMu.RLock()
	defer followersMu.RUnlock()
	for _, f := range followers[dir] {
		if !f.keep(rec) {
			continue
		}
		f.mu.Lock()
		if len(f.records) < f.limit {
			f.records = append(f.records, rec)
		} else {
			f.missed = true
		}
		f.mu.Unlock()
	}
}
