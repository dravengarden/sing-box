package tcpinfo

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

type carrierPoolContextKey struct{}

// ContextWithCarrierPool binds pool to ctx so low-level TCP dialers can
// register physical *net.TCPConn carriers at dial birth even when upper
// protocol layers (e.g. Shadowsocks earlyConn) wrap connections opaquely.
func ContextWithCarrierPool(ctx context.Context, pool *CarrierPool) context.Context {
	if pool == nil {
		return ctx
	}
	return context.WithValue(ctx, carrierPoolContextKey{}, pool)
}

// CarrierPoolFromContext returns the CarrierPool bound to ctx, if any.
func CarrierPoolFromContext(ctx context.Context) *CarrierPool {
	if ctx == nil {
		return nil
	}
	pool, _ := ctx.Value(carrierPoolContextKey{}).(*CarrierPool)
	return pool
}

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
	SegsIn          uint32
	DataSegsOut     uint32
	BytesReceived   uint64
	BytesAcked      uint64
	RemoteIP        netip.Addr
}

// Totals are cumulative kernel counters over every carrier a pool has tracked,
// plus live gauges. Out-of-order arrivals indicate loss or reordering toward
// this host and retransmits loss away from it; neither is itself a loss rate.
type Totals struct {
	SegsIn        uint64
	OutOfOrderIn  uint64
	DataSegsOut   uint64
	Retransmits   uint64
	BytesReceived uint64
	BytesAcked    uint64
	// Carriers and MedianRTT describe the carriers open now.
	Carriers  int
	MedianRTT time.Duration
}

// CarrierTotalsProvider is implemented by outbounds whose multiplex client
// tracks its physical carriers.
type CarrierTotalsProvider interface {
	CarrierTotals() Totals
}

func remoteAddrIP(tcp *net.TCPConn) netip.Addr {
	if tcp == nil {
		return netip.Addr{}
	}
	addr, ok := tcp.RemoteAddr().(*net.TCPAddr)
	if !ok || addr == nil {
		return netip.Addr{}
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return netip.Addr{}
	}
	return ip.Unmap()
}

// CarrierProvider is implemented by multiplexed outbounds/clients to expose
// passive physical-carrier TCP_INFO and active carrier pool occupancy without
// unwrapping virtual mux streams.
type CarrierProvider interface {
	CarrierTCPInfo() (Snapshot, int)
}

// CarrierInspector exposes side-effect-free physical carrier occupancy and
// peer IP snapshots without mutating retransmission delta baselines.
type CarrierInspector interface {
	ActiveCarrierCount() int
	ActiveCarrierRemoteIPs() []netip.Addr
}

type upstreamProvider interface {
	Upstream() any
}

type netConnProvider interface {
	NetConn() net.Conn
}

// UnwrapTCPConn walks sing-box / sing Upstream() and TLS NetConn() wrappers
// (bounded depth) to locate the underlying *net.TCPConn when present.
func UnwrapTCPConn(conn net.Conn) (*net.TCPConn, bool) {
	var cur any = conn
	for depth := 0; depth < 16 && cur != nil; depth++ {
		if tcp, ok := cur.(*net.TCPConn); ok {
			return tcp, true
		}
		var next any
		if u, ok := cur.(upstreamProvider); ok {
			next = u.Upstream()
		} else if n, ok := cur.(netConnProvider); ok {
			next = n.NetConn()
		} else {
			return nil, false
		}
		if next == cur {
			return nil, false
		}
		cur = next
	}
	return nil, false
}

// Read returns passive kernel TCP_INFO for conn if it wraps a *net.TCPConn on
// a supported platform. Otherwise Valid is false; RemoteIP is still populated
// whenever an underlying *net.TCPConn is unwrapped.
func Read(conn net.Conn) Snapshot {
	tcp, ok := UnwrapTCPConn(conn)
	if !ok || tcp == nil {
		return Snapshot{}
	}
	snap := readTCPConn(tcp)
	snap.RemoteIP = remoteAddrIP(tcp)
	return snap
}

type carrierEntry struct {
	conn             *net.TCPConn
	lastTotalRetrans uint32
	seeded           bool
	// counted is the last reading already added to the pool totals.
	counted Snapshot
}

// CarrierPool tracks active physical *net.TCPConn carriers underneath a mux
// client so telemetry can sample real kernel RTT, incremental retransmit deltas,
// and active carrier pool occupancy without sending any extra wire traffic.
type CarrierPool struct {
	mu      sync.Mutex
	entries map[*net.TCPConn]*carrierEntry
	totals  Totals
}

// countLocked adds a carrier's growth since its last reading. A carrier is
// tracked from birth, so its first reading counts in full. The 32-bit kernel
// counters may wrap; unsigned subtraction stays correct across one wrap.
func (p *CarrierPool) countLocked(e *carrierEntry, s Snapshot) {
	if !s.Valid {
		return
	}
	p.totals.SegsIn += uint64(s.SegsIn - e.counted.SegsIn)
	p.totals.OutOfOrderIn += uint64(s.RcvOOOPack - e.counted.RcvOOOPack)
	p.totals.DataSegsOut += uint64(s.DataSegsOut - e.counted.DataSegsOut)
	p.totals.Retransmits += uint64(s.TotalRetrans - e.counted.TotalRetrans)
	p.totals.BytesReceived += s.BytesReceived - e.counted.BytesReceived
	p.totals.BytesAcked += s.BytesAcked - e.counted.BytesAcked
	e.counted = s
}

// Totals reads every open carrier once and returns the cumulative counters.
// It does not touch the retransmit baselines Sample reports against.
func (p *CarrierPool) Totals() Totals {
	if p == nil {
		return Totals{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	rtts := make([]time.Duration, 0, len(p.entries))
	for _, e := range p.entries {
		s := readTCPConn(e.conn)
		p.countLocked(e, s)
		if s.Valid && s.RTT > 0 {
			rtts = append(rtts, s.RTT)
		}
	}
	totals := p.totals
	totals.Carriers = len(p.entries)
	if len(rtts) > 0 {
		slices.Sort(rtts)
		totals.MedianRTT = rtts[len(rtts)/2]
	}
	return totals
}

func NewCarrierPool() *CarrierPool {
	return &CarrierPool{entries: make(map[*net.TCPConn]*carrierEntry)}
}

// Track registers conn's underlying *net.TCPConn (if any) and returns a
// lightweight wrapper that unregisters it on Close().
func (p *CarrierPool) Track(conn net.Conn) net.Conn {
	if p == nil || conn == nil {
		return conn
	}
	tcp, ok := UnwrapTCPConn(conn)
	if !ok || tcp == nil {
		return conn
	}
	p.mu.Lock()
	if _, exists := p.entries[tcp]; exists {
		p.mu.Unlock()
		return conn
	}
	if len(p.entries) < 256 {
		p.entries[tcp] = &carrierEntry{conn: tcp}
	}
	p.mu.Unlock()
	return &trackedCarrierConn{Conn: conn, pool: p, tcp: tcp}
}

func (p *CarrierPool) remove(tcp *net.TCPConn) {
	if p == nil || tcp == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.entries[tcp]; e != nil {
		p.countLocked(e, readTCPConn(tcp))
		delete(p.entries, tcp)
	}
}

// Clear drops all tracked carriers when the parent mux client closes.
func (p *CarrierPool) Clear() {
	if p == nil {
		return
	}
	p.mu.Lock()
	clear(p.entries)
	p.mu.Unlock()
}

// ActiveCount returns the current number of open physical TCP carriers.
func (p *CarrierPool) ActiveCount() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	n := len(p.entries)
	p.mu.Unlock()
	return n
}

// ActiveRemoteIPs returns a bounded, deduplicated, deterministically sorted
// list of remote peer IPs across active physical TCP carriers without mutating
// any retransmission baselines.
func (p *CarrierPool) ActiveRemoteIPs() []netip.Addr {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.entries) == 0 {
		return nil
	}
	const maxIPs = 16
	ips := make([]netip.Addr, 0, min(len(p.entries), maxIPs))
	for _, e := range p.entries {
		ip := remoteAddrIP(e.conn)
		if !ip.IsValid() || slices.Contains(ips, ip) {
			continue
		}
		ips = append(ips, ip)
		if len(ips) >= maxIPs {
			break
		}
	}
	slices.SortFunc(ips, func(a, b netip.Addr) int { return a.Compare(b) })
	return ips
}

// Sample reads kernel TCP_INFO across active carriers, returning an aggregate
// Snapshot (median RTT, summed incremental retransmit deltas, max delivery rate)
// and the active carrier count.
func (p *CarrierPool) Sample() (Snapshot, int) {
	if p == nil {
		return Snapshot{}, 0
	}
	p.mu.Lock()
	entries := make([]*carrierEntry, 0, len(p.entries))
	for _, e := range p.entries {
		entries = append(entries, e)
	}
	p.mu.Unlock()

	count := len(entries)
	if count == 0 {
		return Snapshot{}, 0
	}
	rtts := make([]time.Duration, 0, count)
	var agg Snapshot
	var validCount int

	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range entries {
		if _, stillActive := p.entries[e.conn]; !stillActive {
			continue
		}
		if !agg.RemoteIP.IsValid() {
			agg.RemoteIP = remoteAddrIP(e.conn)
		}
		s := readTCPConn(e.conn)
		if !s.Valid {
			continue
		}
		validCount++
		if s.RTT > 0 {
			rtts = append(rtts, s.RTT)
		}
		if s.DeliveryRateBps > agg.DeliveryRateBps {
			agg.DeliveryRateBps = s.DeliveryRateBps
		}
		agg.Lost += s.Lost
		agg.RcvOOOPack += s.RcvOOOPack
		agg.Unacked += s.Unacked
		agg.SndCwnd += s.SndCwnd
		if e.seeded {
			if s.TotalRetrans >= e.lastTotalRetrans {
				agg.Retransmits += s.TotalRetrans - e.lastTotalRetrans
			}
		} else {
			e.seeded = true
		}
		e.lastTotalRetrans = s.TotalRetrans
		agg.TotalRetrans += s.TotalRetrans
	}
	if validCount == 0 {
		return Snapshot{RemoteIP: agg.RemoteIP}, count
	}
	agg.Valid = true
	if len(rtts) > 0 {
		slices.Sort(rtts)
		agg.RTT = rtts[len(rtts)/2]
	}
	return agg, count
}

type trackedCarrierConn struct {
	net.Conn
	pool      *CarrierPool
	tcp       *net.TCPConn
	closeOnce sync.Once
}

func (c *trackedCarrierConn) Upstream() any {
	return c.Conn
}

func (c *trackedCarrierConn) ReaderReplaceable() bool {
	return true
}

func (c *trackedCarrierConn) WriterReplaceable() bool {
	return true
}

func (c *trackedCarrierConn) Close() error {
	c.closeOnce.Do(func() {
		c.pool.remove(c.tcp)
	})
	return c.Conn.Close()
}
