//go:build with_gvisor

package tailscale

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/ipn"
	"github.com/sagernet/tailscale/ipn/store/mem"
	"github.com/sagernet/tailscale/tailcfg"
	"github.com/sagernet/tailscale/tsnet"
	"github.com/sagernet/tailscale/types/key"
	"github.com/sagernet/tailscale/types/netmap"
	"github.com/sagernet/tailscale/types/persist"
	"github.com/sagernet/tailscale/wgengine"
	"golang.org/x/net/netutil"
)

func TestCFRecoveryOptions(t *testing.T) {
	for _, mode := range []string{"", "legacy_only", "cf_shadow", "cf_canary_guarded"} {
		opts := &option.TailscaleCFTailnetOptions{Mode: mode, Recovery: &option.TailscaleCFRecoveryOptions{}}
		if _, err := newCFTailnetRuntime(opts); err == nil || !strings.Contains(err.Error(), "cf_primary") {
			t.Fatalf("mode %q: %v", mode, err)
		}
	}
	opts := &option.TailscaleCFTailnetOptions{Mode: "cf_primary"}
	rt, err := newCFTailnetRuntime(opts)
	if err != nil {
		t.Fatal(err)
	}
	ep := Endpoint{cfTailnet: rt, server: &tsnet.Server{}}
	ep.configureRecovery(nil)
	if err := ep.startRecovery(nil, nil); err != nil || ep.server.DiscoKeyStore != nil || rt.recovery != nil {
		t.Fatal("unexpected recovery without options")
	}
	opts.Recovery = &option.TailscaleCFRecoveryOptions{HawkID: "hawk", Port: 8723}
	if _, err = newCFTailnetRuntime(opts); err == nil {
		t.Fatal("missing identity accepted")
	}
	opts.MonotonicStorePath = "mono"
	edge := &controlws.EdgeClient{ParsedCert: &controlws.DeviceCert{StableID: "hawk"}}
	for _, o := range []option.TailscaleCFRecoveryOptions{
		{Port: 8723}, {HawkID: "peer"}, {HawkID: "peer", Port: 1, MirrorDir: "/tmp"},
		{HawkID: "peer", Port: 1, ControlSocket: "relative"},
		{HawkID: "hawk", Port: 1}, {HawkID: "hawk", Port: 1, MirrorDir: "/m", PublicationDir: "/m/"},
	} {
		opts.Recovery = &o
		if _, err = newCFRecovery(opts, edge); err == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}

// A pipe listener keeps HTTP and WebSocket traffic inside the synctest clock.
type pipeListener struct {
	addr     netip.AddrPort
	incoming chan net.Conn
	done     chan struct{}
	once     sync.Once
}

func newPipeListener(addr netip.AddrPort) *pipeListener {
	return &pipeListener{addr: addr, incoming: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Addr() net.Addr { return net.TCPAddrFromAddrPort(l.addr) }

func (l *pipeListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.incoming:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

type remoteConn struct {
	net.Conn
	remote netip.Addr
}

func (c remoteConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.remote, 12345))
}

func (l *pipeListener) dial(ctx context.Context, src netip.Addr) (net.Conn, error) {
	a, b := net.Pipe()
	select {
	case l.incoming <- remoteConn{b, src}:
		return a, nil
	case <-l.done:
	case <-ctx.Done():
	}
	a.Close()
	b.Close()
	return nil, net.ErrClosed
}

type testTunnel struct {
	local    netip.Addr
	peer     wgengine.PeerForIP
	listener *atomic.Pointer[pipeListener]
	pings    atomic.Int64
}

func (m *testTunnel) TailscaleIPs() (netip.Addr, netip.Addr) { return m.local, netip.Addr{} }

func (m *testTunnel) PeerForIP(netip.Addr) (wgengine.PeerForIP, bool) { return m.peer, true }

func (m *testTunnel) Listen(network, addr string) (net.Listener, error) {
	if network != "tcp" || addr != netip.AddrPortFrom(m.local, 8723).String() {
		panic("unexpected bind")
	}
	l := newPipeListener(netip.MustParseAddrPort(addr))
	m.listener.Store(l)
	return l, nil
}

func (m *testTunnel) DialBound(ctx context.Context, local netip.Addr, dst netip.AddrPort) (net.Conn, error) {
	l := m.listener.Load()
	if dst != l.addr {
		return nil, net.ErrClosed
	}
	if local != m.local {
		panic("unexpected dial")
	}
	return l.dial(ctx, local)
}

func (m *testTunnel) PingDisco(context.Context, netip.Addr) bool {
	m.pings.Add(1)
	return true
}

func (m *testTunnel) Paths() map[key.NodePublic]bool { return nil }

func (m *testTunnel) Running() bool { return true }

func (m *testTunnel) OnNetworkChange(func()) func() { return func() {} }

func testHawkPeer() wgengine.PeerForIP {
	host := netip.MustParsePrefix("100.64.10.1/32")
	return wgengine.PeerForIP{Node: (&tailcfg.Node{StableID: "hawk", Addresses: []netip.Prefix{host}}).View(), Route: host}
}

func TestCFRecoveryDial(t *testing.T) {
	r := &cfRecovery{config: controlws.RecoveryConfig{HawkID: "hawk", Port: 8723}}
	rt := &cfTailnetRuntime{recovery: r, verifier: &controlws.ClientVerifier{}, edge: &controlws.EdgeClient{}}
	ep := Endpoint{cfTailnet: rt, server: &tsnet.Server{}}
	m := &testTunnel{local: netip.MustParseAddr("100.64.10.2"), peer: testHawkPeer()}
	ep.configureRecovery(m)
	reject := func(dst string) {
		t.Helper()
		if _, err := r.config.DialContext(t.Context(), netip.MustParseAddrPort(dst)); err == nil {
			t.Fatal("allowed", dst)
		}
	}
	const hawk = "100.64.10.1:8723"
	reject("100.64.10.1:1")
	reject("100.64.10.2:8723")
	reject("127.0.0.1:8723")
	m.peer.Route = netip.MustParsePrefix("100.64.10.0/24")
	reject(hawk)
	m.peer = testHawkPeer()
	m.peer.IsSelf = true
	reject(hawk)
	m.peer = testHawkPeer()
	m.peer.Node = (&tailcfg.Node{StableID: "other", Addresses: []netip.Prefix{m.peer.Route}}).View()
	reject(hawk)
	m.peer.Node = (&tailcfg.Node{StableID: "hawk"}).View()
	reject(hawk)
}

// Serve the authority projection and fan out all three clients' real first
// runtime_update messages. Closing the worker also closes hijacked sockets.
func recoveryWorker(t *testing.T, env *controlws.SignedEnvelope) (*http.Client, func()) {
	l := newPipeListener(netip.MustParseAddrPort("127.0.0.1:80"))
	var mu sync.Mutex
	var updates []json.RawMessage
	ready, stop := make(chan struct{}), make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/edge/challenge" {
			fmt.Fprint(w, "{}")
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.CloseNow()
		_, raw, err := conn.Read(r.Context())
		var msg struct{ Runtime json.RawMessage }
		if err != nil || json.Unmarshal(raw, &msg) != nil || msg.Runtime == nil {
			t.Error("missing runtime")
			return
		}
		mu.Lock()
		updates = append(updates, msg.Runtime)
		if len(updates) == 3 {
			close(ready)
		}
		mu.Unlock()
		select {
		case <-ready:
		case <-stop:
			return
		}
		for _, msg := range []any{map[string]any{"type": "projection", "envelope": env}, map[string]any{"type": "runtime_snapshot", "runtimes": updates}} {
			data, _ := json.Marshal(msg)
			if err := conn.Write(r.Context(), websocket.MessageText, data); err != nil {
				t.Error(err)
				return
			}
		}
		<-stop
	})}
	go server.Serve(l)
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return l.dial(ctx, l.addr.Addr()) }}
	return &http.Client{Transport: tr}, sync.OnceFunc(func() { close(stop); server.Close(); tr.CloseIdleConnections() })
}

func TestCFRecoveryWorkerOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ms := uint64(time.Now().UnixMilli())
		rootPub, root, _ := ed25519.GenerateKey(nil)
		authPub, auth, _ := ed25519.GenerateKey(nil)
		recPub, rec, _ := ed25519.GenerateKey(nil)
		p := controlws.SecurityProjection{Version: 1, TrustEpoch: 1, PolicyRevision: 1, IssuedAtMs: ms - 1000, NotAfterMs: ms + 3600000}
		var keys []ed25519.PrivateKey
		for i, id := range []string{"hawk", "a", "b"} {
			pub, priv, _ := ed25519.GenerateKey(nil)
			keys = append(keys, priv)
			ip := fmt.Sprintf("100.64.10.%d", i+1)
			p.Devices = append(p.Devices, controlws.AuthoritativeDevice{
				StableID: id, GivenName: id, Generation: 1, AuthEpoch: 1,
				MachineKeyHex: hex.EncodeToString(pub), IPv4: ip, AllowedIPs: []string{ip + "/32"},
			})
		}
		env, err := controlws.SignEnvelope(p, controlws.DomainProjection, "auth", auth)
		if err != nil {
			t.Fatal(err)
		}
		httpClient, stop := recoveryWorker(t, env)
		defer stop()
		var listener atomic.Pointer[pipeListener]
		var clients []*controlws.ControlClient
		var runtimes []*cfTailnetRuntime
		var hawk *testTunnel
		var tunnels []*testTunnel
		pubDir := t.TempDir()
		for i, d := range p.Devices {
			dir := t.TempDir()
			cert := controlws.DeviceCert{
				Version: 1, StableID: d.StableID, Generation: 1, MachineKeyHex: d.MachineKeyHex,
				AuthEpoch: 1, IssuedAtMs: ms - 1000, ExpiresAtMs: ms + 86400000,
			}
			signed, err := controlws.SignEnvelope(cert, controlws.DomainDeviceCert, "auth", auth)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(signed)
			o := &option.TailscaleCFTailnetOptions{
				Mode:                    "cf_primary",
				ControlURL:              "http://worker.test",
				AuthorityPublicKeyHex:   hex.EncodeToString(authPub),
				OfflineRootPublicKeyHex: hex.EncodeToString(rootPub),
				DeviceCertPath:          filepath.Join(dir, "cert"),
				MachineKeyPath:          filepath.Join(dir, "key"),
				MonotonicStorePath:      filepath.Join(dir, "mono"),
				Recovery:                &option.TailscaleCFRecoveryOptions{HawkID: "hawk", Port: 8723},
			}
			if i == 0 {
				o.Recovery.MirrorDir = filepath.Join(dir, "mirror")
				o.Recovery.PublicationDir = pubDir
			}
			if err = os.WriteFile(o.DeviceCertPath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(o.MachineKeyPath, []byte(hex.EncodeToString(keys[i].Seed())), 0600); err != nil {
				t.Fatal(err)
			}
			rt, err := newCFTailnetRuntime(o)
			if err != nil {
				t.Fatal(err)
			}
			runtimes = append(runtimes, rt)
			ep := Endpoint{cfTailnet: rt, server: &tsnet.Server{}, logger: log.NewNOPFactory().Logger()}
			m := &testTunnel{local: netip.MustParseAddr(d.IPv4), peer: testHawkPeer(), listener: &listener}
			tunnels = append(tunnels, m)
			if i == 0 {
				hawk = m
			}
			ep.configureRecovery(m)
			getter := rt.ControlClientGetter(httpClient)
			cc, err := getter(controlclient.Options{
				DiscoPublicKey: ep.server.DiscoKeyStore.LoadOrCreate().Public(),
				Logf:           t.Logf,
				GetMachinePrivateKey: func() (key.MachinePrivate, error) {
					t.Fatal("called back into locked LocalBackend")
					return key.MachinePrivate{}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer cc.Shutdown()
			clients = append(clients, cc.(*controlws.ControlClient))
			scope := adapter.NewScope(t.Context(), ep.logger)
			defer scope.Close()
			if err := ep.startRecovery(scope, m); err != nil {
				t.Fatal(err)
			}
		}
		advance := func(d time.Duration) { time.Sleep(d); synctest.Wait() }
		advance(2 * time.Second)
		for i, c := range clients {
			if !c.Connected() || len(c.LastNetMap().Peers) != 2 {
				t.Fatalf("client %d missing Worker state", i)
			}
		}
		started := make([]int64, len(tunnels))
		for i, m := range tunnels {
			started[i] = m.pings.Load()
		}
		advance(30 * time.Second) // Shorter than a keepalive.
		for i, m := range tunnels {
			if m.pings.Load() != started[i] {
				t.Fatalf("client %d pinged idle peers while the Worker was up", i)
			}
		}
		stop()
		synctest.Wait()
		advance(recoveryPathDelay - time.Second)
		for i, m := range tunnels {
			if m.pings.Load() != started[i] {
				t.Fatalf("client %d pinged after a short interruption", i)
			}
		}
		advance(recoveryPathTick + 45*time.Second)
		for i, m := range tunnels {
			if n := m.pings.Load() - started[i]; n != 2 {
				t.Fatalf("client %d sent %d pings, want one for each peer", i, n)
			}
		}
		first := listener.Load()
		if first == nil {
			t.Fatal("missing Hawk listener")
		}
		clients[0].SetPaused(true)
		advance(2 * time.Second)
		select {
		case <-first.done:
		default:
			t.Fatal("pause did not close listener")
		}
		if listener.Load() != first {
			t.Fatal("bound while paused")
		}
		clients[0].SetPaused(false)
		advance(2 * time.Second)
		if listener.Load() == first {
			t.Fatal("no rebind after unpause")
		}
		del, err := controlws.SignEnvelope(controlws.RecoveryDelegation{
			Version: 1, TrustEpoch: 2, RecoverySignerKeyID: "rec",
			RecoveryVerifyingKeyHex: hex.EncodeToString(recPub), IssuedAtMs: ms - 2000, ExpiresAtMs: ms + 86400000,
		}, controlws.DomainRecoveryDelegation, "root", root)
		if err != nil {
			t.Fatal(err)
		}
		publish := func() {
			p.TrustEpoch = 2
			p.PolicyRevision++
			p.IssuedAtMs = uint64(time.Now().UnixMilli())
			p.NotAfterMs = p.IssuedAtMs + 600000
			proj, err := controlws.SignEnvelope(p, controlws.DomainProjection, "rec", rec)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(map[string]any{"projection": proj, "delegation": del})
			if err = os.WriteFile(filepath.Join(pubDir, "current.json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		publish()
		advance(10 * time.Second)
		if runtimes[0].verifier.ActiveProjection().PolicyRevision != 2 || runtimes[1].verifier.ActiveProjection().PolicyRevision != 1 {
			t.Fatal("unexpected early adoption")
		}
		advance(5 * time.Minute)
		for i, rt := range runtimes {
			if clients[i].Connected() || rt.verifier.ActiveProjection().PolicyRevision != 2 {
				t.Fatalf("client %d failed to adopt during outage", i)
			}
		}
		if files, err := clients[0].MirrorSnapshot(); err != nil || len(files) != 2 {
			t.Fatalf("mirror files=%d err=%v", len(files), err)
		}
		old := listener.Load()
		hawk.local = netip.MustParseAddr("100.64.10.4")
		p.Devices[0].IPv4 = hawk.local.String()
		p.Devices[0].AllowedIPs = []string{hawk.local.String() + "/32"}
		publish()
		advance(8 * time.Second)
		select {
		case <-old.done:
		default:
			t.Fatal("address change did not close listener")
		}
		if listener.Load().addr.Addr() != hawk.local {
			t.Fatal("did not rebind to new address")
		}
		old = listener.Load()
		advance(16 * time.Minute)
		select {
		case <-old.done:
		default:
			t.Fatal("expired lease retained listener")
		}
		publish()
		advance(8 * time.Second)
		if listener.Load() == old {
			t.Fatal("no rebind after lease renewal")
		}
	})
}

type pathTunnel struct {
	testTunnel
	mu        sync.Mutex
	pings     map[netip.Addr]int
	busy, max int
	offline   map[netip.Addr]bool
	paths     map[key.NodePublic]bool
	stopped   atomic.Bool
	linger    time.Duration // of a ping whose context has ended
	changed   func()
	recovery  cfRecovery
}

func (m *pathTunnel) PingDisco(ctx context.Context, ip netip.Addr) bool {
	m.mu.Lock()
	m.pings[ip]++
	m.busy++
	m.max = max(m.max, m.busy)
	offline := m.offline[ip]
	m.mu.Unlock()
	if offline {
		<-ctx.Done()
		time.Sleep(m.linger)
	} else {
		time.Sleep(100 * time.Millisecond)
	}
	m.mu.Lock()
	m.busy--
	m.mu.Unlock()
	return !offline
}

func (m *pathTunnel) Paths() map[key.NodePublic]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.paths)
}

func (m *pathTunnel) Running() bool { return !m.stopped.Load() }

func (m *pathTunnel) OnNetworkChange(f func()) func() { m.changed = f; return func() {} }

func TestRecoveryPaths(t *testing.T) {
	ip := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{100, 64, 10, byte(i + 1)}) }
	build := func(n int) *netmap.NetworkMap {
		nm := new(netmap.NetworkMap)
		for i := range n {
			nm.Peers = append(nm.Peers, (&tailcfg.Node{
				Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public(),
				Addresses: []netip.Prefix{netip.PrefixFrom(ip(i), 32)},
				Endpoints: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:1")},
			}).View())
		}
		return nm
	}
	run := func(t *testing.T, nm *netmap.NetworkMap, f func(m *pathTunnel, set func(*netmap.NetworkMap), expect func(time.Duration, ...int))) {
		synctest.Test(t, func(t *testing.T) {
			m := &pathTunnel{pings: map[netip.Addr]int{}, offline: map[netip.Addr]bool{}, paths: map[key.NodePublic]bool{}}
			var current atomic.Pointer[netmap.NetworkMap]
			current.Store(nm)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); m.recovery.confirmPaths(ctx, m, current.Load) }()
			synctest.Wait()
			f(m, current.Store, func(wait time.Duration, want ...int) {
				t.Helper()
				time.Sleep(wait)
				synctest.Wait()
				m.mu.Lock()
				defer m.mu.Unlock()
				for i, n := range want {
					if m.pings[ip(i)] != n {
						t.Fatalf("peer %d got %d pings, want %d", i, m.pings[ip(i)], n)
					}
				}
			})
			cancel()
			<-done
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.busy != 0 {
				t.Error("ping still running after shutdown")
			}
		})
	}
	const start = recoveryPathDelay + recoveryPathTick + time.Second
	t.Run("once per peer", func(t *testing.T) {
		nm := build(2)
		run(t, nm, func(m *pathTunnel, set func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			expect(recoveryPathDelay-time.Second, 0, 0)
			expect(start, 1, 1)
			same := *nm
			set(&same)
			expect(time.Hour, 1, 1)
			// Only the peer that has really changed gets another ping.
			for i, change := range []func(*tailcfg.Node){
				func(n *tailcfg.Node) { n.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:2")} },
				func(n *tailcfg.Node) { n.DiscoKey = key.NewDisco().Public() },
				func(n *tailcfg.Node) { n.Key = key.NewNode().Public() },
			} {
				next := *nm
				peer := nm.Peers[1].AsStruct()
				change(peer)
				next.Peers = []tailcfg.NodeView{nm.Peers[0], peer.View()}
				nm = &next
				set(nm)
				expect(time.Minute, 1, i+2)
			}
			next := *nm
			peer := nm.Peers[1].AsStruct()
			peer.Addresses = []netip.Prefix{netip.PrefixFrom(ip(2), 32)}
			next.Peers = []tailcfg.NodeView{nm.Peers[0], peer.View()}
			set(&next)
			expect(time.Minute, 1, 4, 1)
			m.changed()
			expect(time.Minute, 2, 4, 2)
		})
	})
	t.Run("interrupted", func(t *testing.T) {
		nm := build(1)
		run(t, nm, func(m *pathTunnel, set func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.stopped.Store(true)
			expect(time.Minute, 0)
			m.stopped.Store(false)
			for range 5 {
				expect(12*time.Second, 0)
				set(nil)
				expect(6*time.Second, 0)
				set(nm)
			}
			expect(start, 1)
			set(nil)
			expect(time.Minute, 1)
			set(nm)
			expect(start, 2)
		})
	})
	t.Run("backoff", func(t *testing.T) {
		nm := build(2)
		run(t, nm, func(m *pathTunnel, _ func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.mu.Lock()
			m.offline[ip(1)] = true
			m.mu.Unlock()
			// Pings after 0, 10, 25, 50, 95, 180 and 345 s, then every 305 s.
			expect(start, 1, 1)
			expect(6*time.Minute, 1, 7)
			expect(time.Hour, 1, 18)
			m.mu.Lock()
			m.offline[ip(1)] = false
			m.mu.Unlock()
			expect(6*time.Minute, 1, 19)
			// Magicsock drops an address that stops answering.
			m.mu.Lock()
			m.paths[nm.Peers[0].Key()] = false
			m.mu.Unlock()
			expect(12*time.Second, 2, 19)
		})
	})
	t.Run("connection after idle time", func(t *testing.T) {
		nm := build(2)
		run(t, nm, func(m *pathTunnel, set func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.peer = wgengine.PeerForIP{Node: nm.Peers[0]}
			dial := func(limit time.Duration) {
				t.Helper()
				started := time.Now()
				var wg sync.WaitGroup
				for range 5 {
					wg.Go(func() { m.recovery.preparePath(context.Background(), ip(0)) })
				}
				wg.Wait()
				if took := time.Since(started); took > limit {
					t.Fatalf("connection delayed by %v", took)
				}
			}
			dial(0)
			expect(start, 1, 1)
			dial(0)
			expect(5*time.Minute, 1, 1)
			dial(200 * time.Millisecond)
			dial(0)
			expect(time.Minute, 2, 1)
			m.mu.Lock()
			m.offline[ip(0)] = true
			m.mu.Unlock()
			dial(recoveryPathDialWait)
			dial(0)
			expect(0, 3, 1)
			// From now on it is an unconfirmed peer again, with the same pauses.
			expect(time.Minute, 6, 1)
			set(nil)
			expect(time.Minute, 6, 1)
			dial(0)
			expect(0, 6, 1)
		})
	})
	t.Run("connection after the outage", func(t *testing.T) {
		nm := build(1)
		run(t, nm, func(m *pathTunnel, set func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.peer = wgengine.PeerForIP{Node: nm.Peers[0]}
			expect(start, 1)
			expect(time.Minute, 1)
			// The connection has loaded the paths just before.
			ended := m.recovery.paths.Load()
			set(nil)
			expect(recoveryPathTick, 1)
			ended.prepare(context.Background(), ip(0))
			expect(0, 1)
		})
	})
	t.Run("connection while stopping", func(t *testing.T) {
		nm := build(1)
		run(t, nm, func(m *pathTunnel, _ func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.peer = wgengine.PeerForIP{Node: nm.Peers[0]}
			expect(start, 1)
			expect(time.Minute, 1)
			// The endpoint is closing, but confirmPaths has not noticed yet.
			paths := m.recovery.paths.Load()
			paths.cancel()
			paths.prepare(context.Background(), ip(0))
			expect(0, 1)
		})
	})
	t.Run("shutdown during a connection", func(t *testing.T) {
		nm := build(1)
		run(t, nm, func(m *pathTunnel, _ func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.peer = wgengine.PeerForIP{Node: nm.Peers[0]}
			expect(start, 1)
			expect(time.Minute, 1)
			m.mu.Lock()
			m.offline[ip(0)], m.linger = true, 300*time.Millisecond
			m.mu.Unlock()
			go m.recovery.preparePath(context.Background(), ip(0))
			expect(0, 2) // run checks that this ping has ended
		})
	})
	t.Run("change while waiting for a slot", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			nm := build(4)
			m := &pathTunnel{pings: map[netip.Addr]int{}}
			m.peer = wgengine.PeerForIP{Node: nm.Peers[1]}
			var pings sync.WaitGroup
			r := &recoveryPaths{tunnel: m, pings: &pings, slots: make(chan struct{}, 1), peers: map[key.NodePublic]*recoveryPath{}}
			r.ctx, r.cancel = context.WithCancel(t.Context())
			defer r.close()
			r.slots <- struct{}{}
			r.update(nm)
			// Peer 0 waits on, a connection checks 1, 2 changes and 3 leaves.
			r.prepare(t.Context(), ip(1))
			next := *nm
			changed := nm.Peers[2].AsStruct()
			changed.DiscoKey = key.NewDisco().Public()
			next.Peers = []tailcfg.NodeView{nm.Peers[0], nm.Peers[1], changed.View()}
			r.update(&next)
			synctest.Wait()
			<-r.slots
			pings.Wait()
			for i, want := range []int{1, 1, 1, 0} {
				if m.pings[ip(i)] != want {
					t.Errorf("peer %d got %d pings, want %d", i, m.pings[ip(i)], want)
				}
			}
		})
	})
	t.Run("connections to an offline peer", func(t *testing.T) {
		nm := build(1)
		run(t, nm, func(m *pathTunnel, set func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.peer = wgengine.PeerForIP{Node: nm.Peers[0]}
			state := func(online bool, path bool) {
				m.mu.Lock()
				defer m.mu.Unlock()
				m.offline[ip(0)], m.paths[nm.Peers[0].Key()] = !online, path
			}
			count := func() int {
				m.mu.Lock()
				defer m.mu.Unlock()
				return m.pings[ip(0)]
			}
			// One connection per second. Returns how long all of them waited.
			dial := func(n int) (waited time.Duration) {
				for range n {
					began := time.Now()
					m.recovery.preparePath(context.Background(), ip(0))
					waited += time.Since(began)
					time.Sleep(time.Second)
				}
				return waited
			}
			state(false, false)
			expect(start)
			// An hour has 17 pauses, and after each one connection waits 1 s.
			if waited, pings := dial(3600), count(); waited > 20*time.Second || pings > 30 {
				t.Errorf("connections waited for %v in total, %d pings", waited, pings)
			}
			// Back online: the first connection finds a path in magicsock.
			state(true, true)
			before := count()
			expect(recoveryPathTick+time.Second, before+1)
			if waited := dial(20); waited > 0 {
				t.Errorf("connections to the returned peer waited for %v", waited)
			}
			// An address that magicsock still has from before is no such sign.
			state(false, true)
			time.Sleep(recoveryPathFresh)
			before = count()
			if waited, pings := dial(3600), count()-before; waited > 20*time.Second || pings > 30 {
				t.Errorf("connections waited for %v in total, %d pings", waited, pings)
			}
			// A change ends the pause.
			state(true, false)
			peer := nm.Peers[0].AsStruct()
			peer.Endpoints = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:2")}
			next := *nm
			next.Peers = []tailcfg.NodeView{peer.View()}
			before = count()
			set(&next)
			expect(recoveryPathTick+time.Second, before+1)
		})
	})
	t.Run("late failure", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			p := &recoveryPath{retry: recoveryPathRetry}
			began := time.Now()
			time.Sleep(time.Second)
			p.answered()
			p.failed(began)
			if !p.confirmed || !p.next.IsZero() {
				t.Error("an older check replaced the answer")
			}
			time.Sleep(time.Second)
			for range 3 {
				p.failed(time.Now())
			}
			if p.confirmed || time.Until(p.next) != recoveryPathRetry || p.retry != 2*recoveryPathRetry {
				t.Errorf("confirmed %v, next check in %v, then %v", p.confirmed, time.Until(p.next), p.retry)
			}
			time.Sleep(recoveryPathRetry)
			for _, held := range []struct{ time, pause time.Duration }{
				{time.Second, 2 * recoveryPathRetry}, // comes and goes
				{time.Hour, recoveryPathRetry},
			} {
				p.answered()
				time.Sleep(held.time)
				p.failed(time.Now())
				if time.Until(p.next) != held.pause {
					t.Errorf("pause of %v after a path of %v", time.Until(p.next), held.time)
				}
				time.Sleep(held.pause)
			}
		})
	})
	t.Run("unstable path", func(t *testing.T) {
		nm := build(1)
		run(t, nm, func(m *pathTunnel, _ func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			// Answers every ping, but magicsock never keeps the address.
			m.mu.Lock()
			m.paths[nm.Peers[0].Key()] = false
			m.mu.Unlock()
			expect(time.Hour)
			m.mu.Lock()
			defer m.mu.Unlock()
			if n := m.pings[ip(0)]; n > 20 {
				t.Errorf("%d pings", n)
			}
		})
	})
	t.Run("path appears again and again", func(t *testing.T) {
		nm := build(1)
		run(t, nm, func(m *pathTunnel, _ func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.mu.Lock()
			m.offline[ip(0)] = true
			m.mu.Unlock()
			for i := range 720 {
				m.mu.Lock()
				m.paths[nm.Peers[0].Key()] = i%2 == 0
				m.mu.Unlock()
				expect(recoveryPathTick)
			}
			m.mu.Lock()
			retry := m.recovery.paths.Load().peers[nm.Peers[0].Key()].retry
			m.mu.Unlock()
			if retry != recoveryPathRetryMax {
				t.Errorf("next pause only %v", retry)
			}
		})
	})
	t.Run("connection to a new address", func(t *testing.T) {
		nm := build(1)
		run(t, nm, func(m *pathTunnel, _ func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.peer = wgengine.PeerForIP{Node: nm.Peers[0]}
			expect(start, 1)
			expect(time.Minute, 1)
			m.recovery.preparePath(context.Background(), ip(1))
			expect(0, 1, 1)
		})
	})
	t.Run("large fleet", func(t *testing.T) {
		run(t, build(50), func(m *pathTunnel, _ func(*netmap.NetworkMap), expect func(time.Duration, ...int)) {
			m.mu.Lock()
			for i := range 20 {
				m.offline[ip(i)] = true
			}
			m.mu.Unlock()
			expect(start + 20*time.Second)
			m.mu.Lock()
			defer m.mu.Unlock()
			if len(m.pings) != 50 || m.max != recoveryPathPings {
				t.Fatalf("%d peers pinged, %d at once", len(m.pings), m.max)
			}
		})
	})
}

func TestHawkListenerClosesBusyConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var inner atomic.Pointer[pipeListener]
		m := &testTunnel{local: netip.MustParseAddr("100.64.10.1"), listener: &inner}
		ln := &hawkListener{addr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(m.local, 8723)), tunnel: m}
		// The timeouts and the limit of ServeRecovery.
		s := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, Handler: http.HandlerFunc(
			func(_ http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) })}
		done := make(chan struct{})
		go func() { defer close(done); s.Serve(netutil.LimitListener(ln, 8)) }()
		synctest.Wait()
		for range 8 {
			conn, err := inner.Load().dial(t.Context(), netip.MustParseAddr("100.64.10.2"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			fmt.Fprint(conn, "POST / HTTP/1.1\r\nHost: hawk\r\nContent-Length: 10\r\n\r\n")
		}
		synctest.Wait()
		closed := time.Now()
		ln.Close()
		<-done
		if took := time.Since(closed); took > time.Second {
			t.Fatalf("listener stopped after %v", took)
		}
	})
}

type nodeKeyStore struct {
	mem.Store
	readErr error
	writes  []ipn.StateKey
}

func (s *nodeKeyStore) ReadState(id ipn.StateKey) ([]byte, error) {
	if s.readErr != nil {
		return nil, s.readErr
	}
	return s.Store.ReadState(id)
}

func (s *nodeKeyStore) WriteState(id ipn.StateKey, data []byte) error {
	s.writes = append(s.writes, id)
	return s.Store.WriteState(id, data)
}

func TestRecoveryRetainsNodeKey(t *testing.T) {
	store := new(nodeKeyStore)
	cert := &controlws.DeviceCert{StableID: "hawk", Generation: 1, AuthEpoch: 1}
	first, err := recoveryNodeKey(store, cert)
	if err != nil || first.IsZero() {
		t.Fatal("first node", err)
	}
	cert.ExpiresAtMs++
	restored, err := recoveryNodeKey(store, cert)
	if err != nil || !restored.Equal(first) {
		t.Fatal("node changed after restart or renewal", err)
	}
	for _, change := range []func(){
		func() { cert.Generation++ },
		func() { cert.AuthEpoch++ },
		func() { cert.MachineKeyHex = "other" },
		func() { cert.StableID = "other" },
	} {
		change()
		replacement, err := recoveryNodeKey(store, cert)
		if err != nil || replacement.Equal(first) {
			t.Fatal("reused identity after replacement", err)
		}
		first = replacement
	}
	store.Store.WriteState(store.writes[len(store.writes)-1], []byte("damaged"))
	replacement, err := recoveryNodeKey(store, cert)
	if err != nil || replacement.IsZero() {
		t.Fatal("damaged key not replaced", err)
	}
	if restored, err = recoveryNodeKey(store, cert); err != nil || !restored.Equal(replacement) {
		t.Fatal("replacement not stored", err)
	}
	unreadable := &nodeKeyStore{readErr: errors.New("read failed")}
	if node, err := recoveryNodeKey(unreadable, cert); err == nil || node.IsZero() {
		t.Fatal("ignored read error")
	}
	if len(unreadable.writes) != 0 {
		t.Fatal("overwrote an unreadable store")
	}
}

// A new enrollment must replace the key that LocalBackend kept in its profile.
// LocalBackend, the network map and the published certificate must agree.
func TestRecoveryNodeKeyReplacesProfile(t *testing.T) {
	dir := t.TempDir()
	ms := uint64(time.Now().UnixMilli())
	rootPub, root, _ := ed25519.GenerateKey(nil)
	authPub, auth, _ := ed25519.GenerateKey(nil)
	recPub, rec, _ := ed25519.GenerateKey(nil)
	pub, priv, _ := ed25519.GenerateKey(nil)
	machine := hex.EncodeToString(pub)
	sign := func(payload any, domain, id string, key ed25519.PrivateKey) *controlws.SignedEnvelope {
		t.Helper()
		env, err := controlws.SignEnvelope(payload, domain, id, key)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	delegation := sign(controlws.RecoveryDelegation{
		Version: 1, TrustEpoch: 2, RecoverySignerKeyID: "rec",
		RecoveryVerifyingKeyHex: hex.EncodeToString(recPub), IssuedAtMs: ms - 1000, ExpiresAtMs: ms + 86400000,
	}, controlws.DomainRecoveryDelegation, "root", root)
	if err := os.WriteFile(filepath.Join(dir, "key"), []byte(hex.EncodeToString(priv.Seed())), 0600); err != nil {
		t.Fatal(err)
	}
	offline := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, net.ErrClosed
	}}}
	// A login profile as an earlier Headscale login leaves it behind.
	store := new(nodeKeyStore)
	profile := key.NewNode()
	prefs := ipn.NewPrefs()
	prefs.ControlURL = "http://worker.test"
	prefs.WantRunning = true
	prefs.Persist = &persist.Persist{
		PrivateNodeKey: profile, NodeID: "a", UserProfile: tailcfg.UserProfile{ID: 1, LoginName: "owner"},
	}
	known, _ := json.Marshal(map[ipn.ProfileID]*ipn.LoginProfile{"0001": {
		ID: "0001", Name: "owner", Key: "profile-0001", NodeID: "a", UserProfile: prefs.Persist.UserProfile, ControlURL: prefs.ControlURL,
	}})
	for id, data := range map[ipn.StateKey][]byte{
		ipn.KnownProfilesStateKey: known, ipn.CurrentProfileStateKey: []byte("profile-0001"), "profile-0001": prefs.ToBytes(),
	} {
		if err := store.WriteState(id, data); err != nil {
			t.Fatal(err)
		}
	}
	start := func(generation uint64) key.NodePublic {
		t.Helper()
		raw, _ := json.Marshal(sign(controlws.DeviceCert{
			Version: 1, StableID: "a", Generation: generation, MachineKeyHex: machine,
			AuthEpoch: 1, IssuedAtMs: ms - 1000, ExpiresAtMs: ms + 86400000,
		}, controlws.DomainDeviceCert, "auth", auth))
		if err := os.WriteFile(filepath.Join(dir, "cert"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		rt, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{
			Mode:                    "cf_primary",
			ControlURL:              "http://worker.test",
			AuthorityPublicKeyHex:   hex.EncodeToString(authPub),
			OfflineRootPublicKeyHex: hex.EncodeToString(rootPub),
			DeviceCertPath:          filepath.Join(dir, "cert"),
			MachineKeyPath:          filepath.Join(dir, "key"),
			MonotonicStorePath:      filepath.Join(t.TempDir(), "mono"),
			Recovery:                &option.TailscaleCFRecoveryOptions{HawkID: "hawk", Port: 8723},
		})
		if err != nil {
			t.Fatal(err)
		}
		ep := Endpoint{cfTailnet: rt, logger: log.NewNOPFactory().Logger(), server: &tsnet.Server{
			Dir: filepath.Join(dir, "state"), Store: store, Hostname: "a", ControlURL: "http://worker.test",
			ControlClientGetter: rt.ControlClientGetter(offline), HTTPClient: offline,
			Logf: func(string, ...any) {},
		}}
		ep.configureRecovery(tsnetRecovery{ep.server})
		if err = ep.server.Start(); err != nil {
			t.Fatal(err)
		}
		defer ep.server.Close()
		bundle, _ := json.Marshal(map[string]any{"projection": sign(controlws.SecurityProjection{
			Version: 1, TrustEpoch: 2, PolicyRevision: 1, IssuedAtMs: ms, NotAfterMs: ms + 3600000,
			Devices: []controlws.AuthoritativeDevice{{
				StableID: "a", GivenName: "a", MachineKeyHex: machine, Generation: generation, AuthEpoch: 1,
				IPv4: "100.64.10.2", AllowedIPs: []string{"100.64.10.2/32"},
			}},
		}, controlws.DomainProjection, "rec", rec), "delegation": delegation})
		client := rt.recovery.client.Load()
		if err = client.ImportRecovery(bundle); err != nil {
			t.Fatal(err)
		}
		raw, err = client.ExportRuntime()
		if err != nil {
			t.Fatal(err)
		}
		var update struct{ Runtime controlws.NodeRuntime }
		var published controlws.EphemeralKeyCert
		if err = json.Unmarshal(raw, &update); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(update.Runtime.EphemeralKeyCert.Payload, &published); err != nil {
			t.Fatal(err)
		}
		lb := ep.server.ExportLocalBackend()
		node := lb.NodeKey()
		bytes := node.Raw32()
		if node.IsZero() || lb.NetMapNoPeers() == nil || lb.NetMapNoPeers().NodeKey != node ||
			lb.NetMapNoPeers().SelfNode.Key() != node || published.NodeKeyHex != hex.EncodeToString(bytes[:]) {
			t.Fatal("LocalBackend, network map and certificate disagree on the node key")
		}
		// Without a Worker, relay or peer the backend counts as running until
		// the user stops it.
		tunnel := tsnetRecovery{ep.server}
		if !tunnel.Running() {
			t.Fatal("not running in state ", lb.State())
		}
		stopped := &ipn.MaskedPrefs{WantRunningSet: true}
		if _, err = lb.EditPrefs(stopped); err != nil {
			t.Fatal(err)
		}
		if tunnel.Running() {
			t.Fatal("running in state ", lb.State())
		}
		return node
	}
	first := start(1)
	if first == profile.Public() {
		t.Fatal("took over the node key of the login profile")
	}
	if start(1) != first {
		t.Fatal("node key changed over a restart")
	}
	if start(2) == first {
		t.Fatal("new enrollment kept the node key of the old profile")
	}
}
