package mux

import (
	"net"
	"reflect"
	"sync/atomic"

	"golang.org/x/net/http2"
)

// progressConn counts the bytes a carrier has delivered to its h2 session, so
// the guard can tell a carrier whose PING answer is queued behind bulk data
// from one that delivers nothing.
type progressConn struct {
	net.Conn
	received atomic.Uint64
}

func (c *progressConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.received.Add(uint64(n))
	}
	return n, err
}

func (c *progressConn) Upstream() any { return c.Conn }

// Reads must keep passing through the counter.
func (c *progressConn) ReaderReplaceable() bool { return false }

func (c *progressConn) WriterReplaceable() bool { return true }

// carrierProgress finds the progressConn under an h2 connection. It returns
// nil when the pinned x/net layout changes or the dialer did not install one;
// the guard then treats a missed PING as before, without the progress check.
func carrierProgress(conn *http2.ClientConn) *progressConn {
	field := reflect.ValueOf(conn).Elem().FieldByName("tconn")
	if !field.IsValid() || field.Type() != reflect.TypeFor[net.Conn]() {
		return nil
	}
	current, _ := exposed(field).Interface().(net.Conn)
	var next any = current
	for depth := 0; depth < 8 && next != nil; depth++ {
		if progress, ok := next.(*progressConn); ok {
			return progress
		}
		upstream, ok := next.(interface{ Upstream() any })
		if !ok {
			return nil
		}
		next = upstream.Upstream()
	}
	return nil
}

// GuardStats are process-lifetime counts of carrier guard outcomes across all
// h2mux clients. They carry no leaf identity and never decrease, so they stay
// valid across engine generations.
type GuardStats struct {
	// OpenTimeouts counts streams that got no response within the open timeout.
	OpenTimeouts uint64
	// Replays counts stalled streams replayed on a fresh stream.
	Replays uint64
	// QuarantinedReceiving and QuarantinedSilent split carriers that missed
	// the first PING by whether they delivered data while it was pending.
	QuarantinedReceiving uint64
	QuarantinedSilent    uint64
	// Recovered counts quarantined carriers that answered a later PING.
	Recovered uint64
	// KeptReceiving counts later missed PINGs that did not close the carrier
	// because it was still delivering data.
	KeptReceiving uint64
	// ForceClosed counts carriers closed with active streams.
	ForceClosed uint64
}

var guardStats struct {
	openTimeouts, replays, quarantinedReceiving, quarantinedSilent,
	recovered, keptReceiving, forceClosed atomic.Uint64
}

// ReadGuardStats returns the current process-lifetime guard counts.
func ReadGuardStats() GuardStats {
	return GuardStats{
		OpenTimeouts:         guardStats.openTimeouts.Load(),
		Replays:              guardStats.replays.Load(),
		QuarantinedReceiving: guardStats.quarantinedReceiving.Load(),
		QuarantinedSilent:    guardStats.quarantinedSilent.Load(),
		Recovered:            guardStats.recovered.Load(),
		KeptReceiving:        guardStats.keptReceiving.Load(),
		ForceClosed:          guardStats.forceClosed.Load(),
	}
}
