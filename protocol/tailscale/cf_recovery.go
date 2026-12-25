//go:build with_gvisor

package tailscale

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/net/netmon"
	"github.com/sagernet/tailscale/net/tsaddr"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tsnet"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
	"github.com/sagernet/tailscale/wgengine"
)

type cfRecovery struct {
	nodePrivate func() key.NodePrivate
	config      controlws.RecoveryConfig
	socket      string
	client      atomic.Pointer[controlws.ControlClient]
	paths       atomic.Pointer[recoveryPaths] // nil unless there is an outage
}

func newCFRecovery(opts *option.TailscaleCFTailnetOptions, edge *controlws.EdgeClient) (*cfRecovery, error) {
	o := opts.Recovery
	if o == nil {
		return nil, nil
	}
	if edge == nil || opts.MonotonicStorePath == "" {
		return nil, errors.New("requires control identity and monotonic_store_path")
	}
	if o.HawkID == "" || strings.TrimSpace(o.HawkID) != o.HawkID || o.Port == 0 {
		return nil, errors.New("requires hawk_id and nonzero port")
	}
	if o.ControlSocket != "" && (runtime.GOOS != "linux" && runtime.GOOS != "darwin" || !filepath.IsAbs(o.ControlSocket)) {
		return nil, errors.New("control_socket requires an absolute path on Linux or macOS")
	}
	_, cert := edge.Credentials()
	if cert.StableID == o.HawkID {
		if !filepath.IsAbs(o.MirrorDir) || !filepath.IsAbs(o.PublicationDir) || filepath.Clean(o.MirrorDir) == filepath.Clean(o.PublicationDir) {
			return nil, errors.New("Hawk requires distinct absolute mirror_dir and publication_dir")
		}
	} else if o.MirrorDir != "" || o.PublicationDir != "" {
		return nil, errors.New("only Hawk may set mirror_dir and publication_dir")
	}
	return &cfRecovery{
		config: controlws.RecoveryConfig{
			HawkID:         o.HawkID,
			Port:           o.Port,
			MirrorDir:      o.MirrorDir,
			PublicationDir: o.PublicationDir,
		},
		socket: o.ControlSocket,
	}, nil
}

// recoveryTunnel deliberately has no host dialer or DNS resolver.
type recoveryTunnel interface {
	TailscaleIPs() (netip.Addr, netip.Addr)
	PeerForIP(netip.Addr) (wgengine.PeerForIP, bool)
	DialBound(context.Context, netip.Addr, netip.AddrPort) (net.Conn, error)
	Listen(string, string) (net.Listener, error)
	// PingDisco reports whether the peer answered on a direct path.
	PingDisco(context.Context, netip.Addr) bool
	// Paths reports whether a direct path works. It omits idle peers without one.
	Paths() map[key.NodePublic]bool
	// Running reports whether the engine is up, also without any live path.
	Running() bool
	// OnNetworkChange calls f after a change that discards all direct paths.
	OnNetworkChange(f func()) (unregister func())
}

type tsnetRecovery struct{ *tsnet.Server }

func (s tsnetRecovery) PeerForIP(ip netip.Addr) (wgengine.PeerForIP, bool) {
	return s.ExportLocalBackend().PeerForIP(ip)
}

func (s tsnetRecovery) DialBound(ctx context.Context, local netip.Addr, dst netip.AddrPort) (net.Conn, error) {
	conn, err := s.ExportNetstack().DialContextTCPWithBind(ctx, local, dst)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (s tsnetRecovery) PingDisco(ctx context.Context, ip netip.Addr) bool {
	result, err := s.ExportLocalBackend().Ping(ctx, ip, tailcfg.PingDisco, 0)
	return err == nil && result.Err == "" && result.Endpoint != ""
}

func (s tsnetRecovery) Paths() map[key.NodePublic]bool {
	paths := make(map[key.NodePublic]bool)
	for node, peer := range s.ExportLocalBackend().Status().Peer {
		if direct := peer.CurAddr != ""; direct || peer.Active {
			paths[node] = direct
		}
	}
	return paths
}

func (s tsnetRecovery) Running() bool {
	switch s.ExportLocalBackend().State() {
	case ipn.Running, ipn.Starting, ipn.NeedsMachineAuth:
		// LocalBackend leaves Starting only with a live relay or peer, which a
		// client restarted in an outage does not have. Network maps built by
		// controlws carry no MachineAuthorized flag, so CF clients normally stay
		// in NeedsMachineAuth. Both have a configured engine.
		return true
	default:
		return false
	}
}

func (s tsnetRecovery) OnNetworkChange(f func()) func() {
	return s.Sys().NetMon.Get().RegisterChangeCallback(func(delta *netmon.ChangeDelta) {
		// The same condition makes magicsock rebind and forget its paths.
		if delta.RebindLikelyRequired {
			f()
		}
	})
}

func (t *Endpoint) configureRecovery(tunnel recoveryTunnel) {
	r := t.cfTailnet
	if r == nil || r.recovery == nil {
		return
	}
	t.server.DiscoKeyStore = controlws.NewDiscoKeyStore(r.verifier, r.edge, r.telemetry)
	r.recovery.nodePrivate = func() key.NodePrivate {
		_, cert := r.edge.Credentials()
		node, err := recoveryNodeKey(t.server.Store, cert)
		if err != nil {
			t.logger.Warn("cf_tailnet recovery could not retain node identity")
		}
		return node
	}
	rc := &r.recovery.config
	if rc.MirrorDir == "" {
		rc.DialContext = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			if !tsaddr.IsTailscaleIP(dst.Addr()) || dst.Addr().Is4In6() || dst.Port() != rc.Port {
				return nil, errors.New("invalid Hawk destination")
			}
			peer, ok := tunnel.PeerForIP(dst.Addr())
			if !ok || !hawkRoute(rc, dst, peer) {
				return nil, errors.New("missing exact Hawk route")
			}
			v4, v6 := tunnel.TailscaleIPs()
			local := v4
			if dst.Addr().Is6() {
				local = v6
			}
			if !tsaddr.IsTailscaleIP(local) || local.BitLen() != dst.Addr().BitLen() {
				return nil, errors.New("missing local tailnet address")
			}
			r.recovery.preparePath(ctx, dst.Addr())
			return tunnel.DialBound(ctx, local, dst)
		}
	}
}

func hawkRoute(rc *controlws.RecoveryConfig, dst netip.AddrPort, p wgengine.PeerForIP) bool {
	ip := dst.Addr()
	if p.IsSelf || !p.Node.Valid() || string(p.Node.StableID()) != rc.HawkID || p.Route != netip.PrefixFrom(ip, ip.BitLen()) {
		return false
	}
	for _, a := range p.Node.Addresses().All() {
		if a == p.Route {
			return true
		}
	}
	return false
}

func (t *Endpoint) startRecovery(scope *adapter.Scope, tunnel recoveryTunnel) error {
	if t.cfTailnet == nil || t.cfTailnet.recovery == nil {
		return nil
	}
	r := t.cfTailnet.recovery
	if r.socket != "" {
		r.startSocket(scope, t.logger)
	}
	if r.config.MirrorDir != "" {
		dirDone := make(chan struct{})
		go func() {
			defer close(dirDone)
			r.watchDirectories(scope.Context(), func(name string) { t.logger.Warn("cf_tailnet recovery ", name, " unavailable, retrying") })
		}()
		scope.Add(func() error { <-dirDone; return nil })
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.serveHawk(scope.Context(), tunnel, func() { t.logger.Warn("cf_tailnet recovery listener failed, retrying") })
		}()
		scope.Add(func() error { <-done; return nil })
	}
	pathsDone := make(chan struct{})
	go func() {
		defer close(pathsDone)
		r.confirmPaths(scope.Context(), tunnel, r.outageMap)
	}()
	scope.Add(func() error { <-pathsDone; return nil })
	t.logger.Info("cf_tailnet recovery enabled")
	return nil
}

// ServeRecovery owns the listener and closes it on pause, lease loss or
// projection changes. Re-read the installed addresses outside NetMap callbacks.
func (r *cfRecovery) serveHawk(ctx context.Context, tunnel recoveryTunnel, failed func()) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		c := r.client.Load()
		if c != nil {
			v4, v6 := tunnel.TailscaleIPs()
			ip := v4
			if !tsaddr.IsTailscaleIP(ip) {
				ip = v6
			}
			if tsaddr.IsTailscaleIP(ip) {
				addr := netip.AddrPortFrom(ip, r.config.Port)
				ln := &hawkListener{addr: net.TCPAddrFromAddrPort(addr), tunnel: tunnel}
				stop := context.AfterFunc(ctx, func() { ln.Close() })
				err := c.ServeRecovery(ln)
				stop()
				if err != nil && !errors.Is(err, controlws.ErrRecoveryDisabled) && ctx.Err() == nil {
					failed()
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

const (
	recoveryPathTick     = 5 * time.Second
	recoveryPathDelay    = 15 * time.Second
	recoveryPathTimeout  = 5 * time.Second
	recoveryPathPings    = 8
	recoveryPathRetry    = 5 * time.Second
	recoveryPathRetryMax = 5 * time.Minute
	recoveryPathFresh    = 30 * time.Second // Common NATs keep an idle mapping this long.
	recoveryPathDialWait = time.Second
)

// outageMap returns the network map while there is no usable Worker session.
func (r *cfRecovery) outageMap() *netmap.NetworkMap {
	c := r.client.Load()
	if c == nil || c.Connected() {
		return nil
	}
	return c.LastNetMap()
}

// Without a confirmed direct path, magicsock sends handshakes only to the
// peer's relay. The relay usually stops together with the Worker, so the first
// initiation and then the first response are lost, 5 s apart. In an outage every
// device therefore confirms its paths before they carry traffic.
//
// Once per peer is enough for that. Every ping starts 45 s of heartbeats, so
// repeating them would drain batteries. Magicsock keeps using a confirmed
// address after it stops trusting it, but behind a NAT the address can be dead
// by then. preparePath checks it again when there is something to send.
func (r *cfRecovery) confirmPaths(ctx context.Context, tunnel recoveryTunnel, outageMap func() *netmap.NetworkMap) {
	var networkChanges atomic.Uint64
	defer tunnel.OnNetworkChange(func() { networkChanges.Add(1) })()
	ticker := time.NewTicker(recoveryPathTick)
	defer ticker.Stop()
	var pings sync.WaitGroup
	defer pings.Wait()
	var started time.Time
	var seenChanges uint64
	var paths *recoveryPaths
	forget := func() {
		r.paths.Store(nil)
		if paths != nil {
			paths.close()
			paths = nil
		}
	}
	defer forget()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		nm := outageMap()
		if nm == nil || !tunnel.Running() {
			started = time.Time{}
			forget()
			continue
		}
		if started.IsZero() {
			started = time.Now()
		}
		if time.Since(started) < recoveryPathDelay {
			continue
		}
		if n := networkChanges.Load(); n != seenChanges {
			seenChanges = n
			forget()
		}
		if paths == nil {
			paths = &recoveryPaths{
				tunnel: tunnel,
				pings:  &pings,
				slots:  make(chan struct{}, recoveryPathPings),
				peers:  make(map[key.NodePublic]*recoveryPath),
			}
			paths.ctx, paths.cancel = context.WithCancel(ctx)
		}
		paths.update(nm)
		r.paths.Store(paths)
	}
}

// recoveryPaths holds the peers of one outage on one network.
type recoveryPaths struct {
	tunnel recoveryTunnel
	pings  *sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc
	slots  chan struct{}
	mu     sync.Mutex
	closed bool // no ping starts any more
	peers  map[key.NodePublic]*recoveryPath
}

// close ends all checks. A connection may still hold on to r afterwards.
func (r *recoveryPaths) close() {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	r.cancel()
}

type recoveryPath struct {
	node      key.NodePublic
	ip        netip.Addr
	disco     key.DiscoPublic
	endpoints []netip.AddrPort
	pinging   bool
	confirmed bool
	since     time.Time     // confirmed since then
	checked   time.Time     // last answer
	dialing   chan struct{} // closed after the ping before a connection
	next      time.Time     // no check before this, set by a failure
	retry     time.Duration
	pathless  bool // magicsock has had no path since the failure
}

func (p *recoveryPath) answered() {
	p.checked = time.Now()
	if !p.confirmed {
		p.confirmed, p.since = true, p.checked
	}
	p.next, p.pathless = time.Time{}, false
}

// failed records a failure of a check that began at the given time.
func (p *recoveryPath) failed(began time.Time) {
	if p.checked.After(began) {
		return // The peer has answered another check since then.
	}
	// Only a path that has lasted ends the growth of the pauses. Otherwise one
	// that comes and goes would be checked all the time.
	if p.confirmed && time.Since(p.since) > p.retry {
		p.retry = recoveryPathRetry
	}
	p.confirmed, p.checked, p.pathless = false, time.Time{}, false
	// Checks that fail together count once.
	if now := time.Now(); !now.Before(p.next) {
		p.next = now.Add(p.retry)
		p.retry = min(2*p.retry, recoveryPathRetryMax)
	}
}

func (r *recoveryPaths) update(nm *netmap.NetworkMap) {
	r.mu.Lock()
	began := time.Now()
	var paths map[key.NodePublic]bool
	for _, p := range r.peers {
		if p.confirmed || !p.next.IsZero() {
			r.mu.Unlock()
			paths = r.tunnel.Paths()
			r.mu.Lock()
			break
		}
	}
	defer r.mu.Unlock()
	current := make(map[key.NodePublic]*recoveryPath, len(nm.Peers))
	for _, peer := range nm.Peers {
		if peer.Addresses().Len() == 0 {
			continue
		}
		ip := peer.Addresses().At(0).Addr()
		p := r.peers[peer.Key()]
		if p == nil || p.ip != ip || p.disco != peer.DiscoKey() || !slices.Equal(p.endpoints, peer.Endpoints().AsSlice()) {
			p = &recoveryPath{node: peer.Key(), ip: ip, disco: peer.DiscoKey(), endpoints: peer.Endpoints().AsSlice(), retry: recoveryPathRetry}
		}
		current[peer.Key()] = p
		direct, known := paths[peer.Key()]
		switch {
		case p.confirmed:
			if known && !direct {
				p.failed(began)
			}
		case !direct:
			p.pathless = true
		case p.pathless:
			// Magicsock got an answer when a connection tried this peer, so it
			// is back. Do not wait for the end of a long pause.
			p.next, p.pathless = time.Time{}, false
		}
		if p.confirmed || p.pinging || time.Now().Before(p.next) {
			continue
		}
		p.pinging = true
		r.pings.Add(1)
		go func() {
			defer r.pings.Done()
			r.confirm(p)
		}()
	}
	r.peers = current
}

func (r *recoveryPaths) confirm(p *recoveryPath) {
	select {
	case r.slots <- struct{}{}:
	case <-r.ctx.Done():
		return
	}
	defer func() { <-r.slots }()
	// The wait can be long. Meanwhile the peer may have changed or left, or a
	// connection has already checked its path.
	r.mu.Lock()
	if r.closed || r.ctx.Err() != nil || r.peers[p.node] != p || p.confirmed || time.Now().Before(p.next) {
		p.pinging = false
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.ctx, recoveryPathTimeout)
	defer cancel()
	began := time.Now()
	ok := r.tunnel.PingDisco(ctx, p.ip)
	r.mu.Lock()
	defer r.mu.Unlock()
	p.pinging = false
	if ok {
		p.answered()
	} else {
		p.failed(began)
	}
}

// preparePath gives magicsock a working address of the peer before the first
// packet of a connection in an outage. WireGuard would otherwise lose that
// packet to an expired address and try again only after 5 s. The connection
// goes ahead without an answer too, only later. After a failure it goes ahead at
// once until the next check is due. An offline peer thus costs little, and one
// that has just come back costs at most the retry of WireGuard.
func (r *cfRecovery) preparePath(ctx context.Context, dst netip.Addr) {
	if paths := r.paths.Load(); paths != nil && dst.IsValid() {
		paths.prepare(ctx, dst)
	}
}

func (r *recoveryPaths) prepare(ctx context.Context, dst netip.Addr) {
	peer, ok := r.tunnel.PeerForIP(dst)
	if !ok || peer.IsSelf || !peer.Node.Valid() {
		return
	}
	r.mu.Lock()
	p := r.peers[peer.Node.Key()]
	if r.closed || p == nil || time.Now().Before(p.next) ||
		!p.checked.IsZero() && time.Since(p.checked) < recoveryPathFresh {
		r.mu.Unlock()
		return
	}
	done := p.dialing
	if done == nil {
		done = make(chan struct{})
		p.dialing = done
		r.pings.Add(1) // before close, so confirmPaths waits for it
		go func() {
			defer r.pings.Done()
			defer close(done)
			// Shared by all connections waiting for this peer.
			pingCtx, cancel := context.WithTimeout(r.ctx, recoveryPathDialWait)
			defer cancel()
			began := time.Now()
			ok := pingCtx.Err() == nil && r.tunnel.PingDisco(pingCtx, dst)
			r.mu.Lock()
			defer r.mu.Unlock()
			p.dialing = nil
			if ok {
				p.answered()
			} else {
				p.failed(began)
			}
		}()
	}
	r.mu.Unlock()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// Defer binding until ServeRecovery has authorized this exact address.
// In particular a paused client must never even briefly open a port.
//
// Close also closes the accepted connections. The connection limit of
// controlws otherwise keeps Serve waiting for a free slot until busy clients
// run into their timeouts.
type hawkListener struct {
	addr   *net.TCPAddr
	tunnel recoveryTunnel
	mu     sync.Mutex
	closed bool
	ln     net.Listener
	conns  map[*hawkConn]struct{}
}

type hawkConn struct {
	net.Conn
	listener *hawkListener
}

func (c *hawkConn) Close() error {
	c.listener.mu.Lock()
	delete(c.listener.conns, c)
	c.listener.mu.Unlock()
	return c.Conn.Close()
}

func (l *hawkListener) Addr() net.Addr { return l.addr }

func (l *hawkListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if l.ln == nil {
		ln, err := l.tunnel.Listen("tcp", l.addr.String())
		if err != nil {
			l.mu.Unlock()
			return nil, err
		}
		l.ln = ln
	}
	ln := l.ln
	l.mu.Unlock()
	conn, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		conn.Close()
		return nil, net.ErrClosed
	}
	c := &hawkConn{Conn: conn, listener: l}
	if l.conns == nil {
		l.conns = make(map[*hawkConn]struct{})
	}
	l.conns[c] = struct{}{}
	return c, nil
}

func (l *hawkListener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	for c := range l.conns {
		c.Conn.Close()
	}
	l.conns = nil
	if l.ln != nil {
		return l.ln.Close()
	}
	return nil
}

// controlws retries publication every five seconds and writes the mirror
// on each verified projection. Directory failures must not block either loop.
func (r *cfRecovery) watchDirectories(ctx context.Context, warn func(string)) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var mirrorFailed, publicationFailed bool
	for {
		if ok := mirrorWritable(r.config.MirrorDir); !ok && !mirrorFailed {
			warn("mirror_dir")
			mirrorFailed = true
		} else if ok {
			mirrorFailed = false
		}
		_, err := os.ReadDir(r.config.PublicationDir)
		if err != nil && !publicationFailed {
			warn("publication_dir")
		}
		publicationFailed = err != nil
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func mirrorWritable(dir string) bool {
	if os.MkdirAll(dir, 0700) != nil {
		return false
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return false
	}
	return canWriteMirror(dir)
}

// Retain the node key in the same private tsnet store as the machine key,
// scoped to this enrollment. LocalBackend's own profile is not scoped: after a
// new enrollment it still holds the key of the previous one, so ignore it.
// The control client reports the returned key back to LocalBackend.
func recoveryNodeKey(store ipn.StateStore, cert *controlws.DeviceCert) (key.NodePrivate, error) {
	node := key.NewNode()
	if store == nil {
		return node, errors.New("missing state store")
	}
	identity := fmt.Sprintf("%q/%d/%d/%q", cert.StableID, cert.Generation, cert.AuthEpoch, cert.MachineKeyHex)
	id := ipn.StateKey(fmt.Sprintf("_cf_node_%x", sha256.Sum256([]byte(identity))))
	raw, err := store.ReadState(id)
	if err == nil {
		var saved key.NodePrivate
		if saved.UnmarshalText(raw) == nil && !saved.IsZero() {
			return saved, nil
		}
	} else if !errors.Is(err, ipn.ErrStateNotExist) {
		// The stored key may still be intact. Use a new one for this run only.
		return node, err
	}
	raw, err = node.MarshalText()
	if err != nil {
		return node, err
	}
	return node, ipn.WriteState(store, id, raw)
}
