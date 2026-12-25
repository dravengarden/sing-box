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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/net/tsaddr"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tsnet"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
	"github.com/sagernet/tailscale/wgengine"
)

type cfRecovery struct {
	nodePrivate func(key.NodePrivate) key.NodePrivate
	config      controlws.RecoveryConfig
	socket      string
	client      atomic.Pointer[controlws.ControlClient]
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
	PingDisco(context.Context, netip.Addr)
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

func (s tsnetRecovery) PingDisco(ctx context.Context, ip netip.Addr) {
	_, _ = s.ExportLocalBackend().Ping(ctx, ip, tailcfg.PingDisco, 0)
}

func (t *Endpoint) configureRecovery(tunnel recoveryTunnel) {
	r := t.cfTailnet
	if r == nil || r.recovery == nil {
		return
	}
	t.server.DiscoKeyStore = controlws.NewDiscoKeyStore(r.verifier, r.edge, r.telemetry)
	r.recovery.nodePrivate = func(existing key.NodePrivate) key.NodePrivate {
		_, cert := r.edge.Credentials()
		node, err := recoveryNodeKey(t.server.Store, cert, existing)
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
		r.confirmPaths(scope.Context(), tunnel)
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

// Keep below common 30 s UDP NAT timeouts.
const recoveryPathInterval = 25 * time.Second

// Without a confirmed direct path, magicsock sends handshakes only to the
// peer's relay. The relay usually stops together with the Worker, so the first
// initiation and then the first response are lost, 5 s apart. While the Worker
// is unreachable every device confirms its paths before they carry traffic.
// A connected client sends nothing here and leaves idle peers alone.
func (r *cfRecovery) confirmPaths(ctx context.Context, tunnel recoveryTunnel) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var last time.Time
	var confirmed *netmap.NetworkMap
	var pings sync.WaitGroup
	defer pings.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		c := r.client.Load()
		if c == nil || c.Connected() {
			continue
		}
		nm := c.LastNetMap()
		if nm == nil || nm == confirmed && time.Since(last) < recoveryPathInterval {
			continue
		}
		last, confirmed = time.Now(), nm
		for _, peer := range nm.Peers {
			if peer.Addresses().Len() == 0 {
				continue
			}
			ip := peer.Addresses().At(0).Addr()
			pings.Add(1)
			go func() {
				defer pings.Done()
				pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				tunnel.PingDisco(pingCtx, ip)
			}()
		}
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

// CF clients do not have a Tailscale login profile, so LocalBackend may
// return an empty Persist on every start. Retain the node key in the same
// private tsnet store as its machine key, scoped to this enrollment.
func recoveryNodeKey(store ipn.StateStore, cert *controlws.DeviceCert, existing key.NodePrivate) (key.NodePrivate, error) {
	if store == nil {
		return existing, nil
	}
	identity := fmt.Sprintf("%q/%d/%d/%q", cert.StableID, cert.Generation, cert.AuthEpoch, cert.MachineKeyHex)
	id := ipn.StateKey(fmt.Sprintf("_cf_node_%x", sha256.Sum256([]byte(identity))))
	if existing.IsZero() {
		raw, err := store.ReadState(id)
		if err == nil {
			var saved key.NodePrivate
			if saved.UnmarshalText(raw) != nil || saved.IsZero() {
				return key.NewNode(), errors.New("invalid stored node identity")
			}
			return saved, nil
		}
		if !errors.Is(err, ipn.ErrStateNotExist) {
			return key.NewNode(), err
		}
		existing = key.NewNode()
	}
	raw, err := existing.MarshalText()
	if err != nil {
		return existing, err
	}
	return existing, ipn.WriteState(store, id, raw)
}
