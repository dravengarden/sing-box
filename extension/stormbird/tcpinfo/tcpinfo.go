package tcpinfo

import (
	"net"
	"time"
)

// Snapshot captures passive kernel TCP transport telemetry for a socket without
// emitting any extra network traffic or altering wire/timing fingerprints.
type Snapshot struct {
	Valid           bool
	RTT             time.Duration
	RTTVar          time.Duration
	Retransmits     uint32
	TotalRetrans    uint32
	Lost            uint32
	RcvOOOPack      uint32
	Unacked         uint32
	SndCwnd         uint32
	DeliveryRateBps uint64
}

type upstreamProvider interface {
	Upstream() any
}

// UnwrapTCPConn walks sing-box / sing Upstream() wrappers (bounded depth) to
// locate the underlying *net.TCPConn when present.
func UnwrapTCPConn(conn net.Conn) (*net.TCPConn, bool) {
	var cur any = conn
	for depth := 0; depth < 16 && cur != nil; depth++ {
		if tcp, ok := cur.(*net.TCPConn); ok {
			return tcp, true
		}
		u, ok := cur.(upstreamProvider)
		if !ok {
			return nil, false
		}
		next := u.Upstream()
		if next == cur {
			return nil, false
		}
		cur = next
	}
	return nil, false
}

// Read returns passive kernel TCP_INFO for conn if it wraps a *net.TCPConn on
// a supported platform. Otherwise Valid is false.
func Read(conn net.Conn) Snapshot {
	tcp, ok := UnwrapTCPConn(conn)
	if !ok || tcp == nil {
		return Snapshot{}
	}
	return readTCPConn(tcp)
}
