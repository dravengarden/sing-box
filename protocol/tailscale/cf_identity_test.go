//go:build with_gvisor

package tailscale

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/derp/derphttp"
	"github.com/sagernet/tailscale/tsnet"
)

func mobileOptions(t *testing.T) (*option.TailscaleCFTailnetOptions, ed25519.PrivateKey) {
	t.Helper()
	auth, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := filemanager.WithDefault(context.Background(), t.TempDir(), "", os.Getuid(), os.Getgid())
	return resolveCFPaths(ctx, &option.TailscaleCFTailnetOptions{
		Mode: "cf_primary", ControlURL: "https://control.example",
		AuthorityPublicKeyHex: hex.EncodeToString(auth), OfflineRootPublicKeyHex: hex.EncodeToString(auth),
		MachineKeyPath: "profile/seed", DeviceCertPath: "profile/cert",
		MonotonicStorePath: "profile/counter", CreateMachineKey: true,
		Recovery: &option.TailscaleCFRecoveryOptions{HawkID: "mirror", Port: 1234},
	}), signer
}

func TestCFBasePaths(t *testing.T) {
	base := t.TempDir()
	ctx := filemanager.WithDefault(context.Background(), base, "", os.Getuid(), os.Getgid())
	absolute := filepath.Join(t.TempDir(), "seed")
	src := &option.TailscaleCFTailnetOptions{
		MachineKeyPath: absolute, DeviceCertPath: "cert", MonotonicStorePath: "counter",
		TelemetryLogPath: "log", Watchdog: &option.TailscaleCFWatchdogOpts{ReceiptPath: "receipt"},
		Recovery: &option.TailscaleCFRecoveryOptions{ControlSocket: "socket", MirrorDir: "mirror", PublicationDir: "publication"},
	}
	o := resolveCFPaths(ctx, src)
	for _, path := range []string{o.DeviceCertPath, o.MonotonicStorePath, o.TelemetryLogPath,
		o.Watchdog.ReceiptPath, o.Recovery.ControlSocket, o.Recovery.MirrorDir, o.Recovery.PublicationDir} {
		if filepath.Dir(path) != base {
			t.Fatal(path)
		}
	}
	if o.MachineKeyPath != absolute || src.Recovery.ControlSocket != "socket" || src.Watchdog.ReceiptPath != "receipt" ||
		resolveCFPaths(ctx, &option.TailscaleCFTailnetOptions{}).DeviceCertPath != "" {
		t.Fatal("changed absolute, empty or original path")
	}
}

type enrollmentLog struct {
	log.ContextLogger
	lines []string
}

func (l *enrollmentLog) Warn(args ...any) { l.lines = append(l.lines, fmt.Sprint(args...)) }

func TestCFEnrollmentOffline(t *testing.T) {
	o, _ := mobileOptions(t)
	logger := &enrollmentLog{ContextLogger: log.NewNOPFactory().Logger()}
	state := filepath.Dir(o.MachineKeyPath)
	for i := range 2 {
		r, err := newCFTailnetRuntime(o)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(o.MachineKeyPath); i == 0 && !errors.Is(err, os.ErrNotExist) {
			t.Fatal("profile validation created a seed")
		}
		ep := &Endpoint{ctx: context.Background(), cfTailnet: r, logger: logger, server: &tsnet.Server{Dir: state}}
		for _, stage := range adapter.ListStartStages {
			if err := ep.Start(stage, nil); err != nil {
				t.Fatal(err)
			}
		}
		if ep.started.Load() || !ep.AwaitingCertificate() || activeCFTailnet.Load() == r ||
			ep.StartTailscalePing(context.Background(), "", nil) != errCFPending ||
			ep.SubscribeTailscaleStatus(context.Background(), nil) != errCFPending {
			t.Fatal("pending endpoint must stay offline")
		}
	}
	key, err := readCFSeed(o.MachineKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	out := strings.Join(logger.lines, "\n")
	if strings.Count(out, hex.EncodeToString(key.Public().(ed25519.PublicKey))) != 1 ||
		strings.Contains(out, hex.EncodeToString(key.Seed())) || strings.Count(out, "missing device certificate") != 2 {
		t.Fatal("unexpected enrollment logs")
	}
	if info, err := os.Stat(o.MachineKeyPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("seed permissions")
	}
	if err := os.Remove(o.MachineKeyPath); err != nil {
		t.Fatal(err)
	}
	if err := ensureCFSeed(o, state, logger.Warn); err == nil {
		t.Fatal("lost seed regenerated before enrollment")
	}
}

func TestCFSeedCrash(t *testing.T) {
	o, _ := mobileOptions(t)
	// Simulate process death after publishing the seed but before logging it.
	_, key, _ := ed25519.GenerateKey(nil)
	if err := publishCFFile(o.MachineKeyPath, []byte(hex.EncodeToString(key.Seed())), false); err != nil {
		t.Fatal(err)
	}
	if err := publishCFFile(o.MachineKeyPath, []byte("replacement"), false); !errors.Is(err, os.ErrExist) {
		t.Fatal("seed publication allowed replacement")
	}
	l := new(enrollmentLog)
	for range 2 {
		if err := ensureCFSeed(o, t.TempDir(), l.Warn); err != nil {
			t.Fatal(err)
		}
	}
	if len(l.lines) != 1 || !strings.Contains(l.lines[0], hex.EncodeToString(key.Public().(ed25519.PublicKey))) {
		t.Fatal("did not resume original enrollment")
	}
}

func TestCFConcurrentSeedCreation(t *testing.T) {
	o, _ := mobileOptions(t)
	state := filepath.Dir(o.MachineKeyPath)
	keys := make(chan string, 2)
	results := make(chan error, 2)
	for range 2 {
		go func() {
			results <- ensureCFSeed(o, state, func(args ...any) { keys <- fmt.Sprint(args...) })
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if len(keys) != 1 {
		t.Fatal("expected one enrollment key")
	}
	if err := os.WriteFile(o.MachineKeyPath+".public", []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ensureCFSeed(o, state, func(...any) { t.Fatal("unexpected key") }); err == nil {
		t.Fatal("corrupt receipt accepted")
	}
}

func TestCFSeedRefusesUnsafeState(t *testing.T) {
	o, _ := mobileOptions(t)
	o.CreateMachineKey = false
	if _, err := newCFTailnetRuntime(o); err == nil {
		t.Fatal("missing host credentials accepted")
	}
	if _, err := os.Stat(o.MachineKeyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("implicit seed creation")
	}
	for _, name := range []string{"cert", "counter", "counter.lkg.json", "counter.disco", "tailscaled.state", "permissions", "damaged", "oversize"} {
		t.Run(name, func(t *testing.T) {
			o, _ := mobileOptions(t)
			state := filepath.Dir(o.MachineKeyPath)
			data := "broken"
			path := filepath.Join(state, name)
			switch name {
			case "permissions":
				path, data = o.MachineKeyPath, strings.Repeat("a", 64)
			case "damaged":
				path = o.MachineKeyPath
			case "oversize":
				path, data = o.MachineKeyPath, strings.Repeat("a", 129)
			}
			if err := publishCFFile(path, []byte(data), false); err != nil {
				t.Fatal(err)
			}
			if name == "permissions" {
				if err := os.Chmod(path, 0644); err != nil {
					t.Fatal(err)
				}
			}
			if err := ensureCFSeed(o, state, func(...any) { t.Fatal("unexpected key") }); err == nil {
				t.Fatal("accepted unsafe state")
			}
		})
	}
}

func TestCFInlineCertificate(t *testing.T) {
	o, signer := mobileOptions(t)
	state := filepath.Dir(o.MachineKeyPath)
	if err := ensureCFSeed(o, state, func(...any) {}); err != nil {
		t.Fatal(err)
	}
	key, err := readCFSeed(o.MachineKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().UnixMilli())
	sign := func(pub ed25519.PublicKey, issued, expires uint64) []byte {
		env, err := controlws.SignEnvelope(controlws.DeviceCert{
			Version: 1, StableID: "client", Generation: 1, AuthEpoch: 1, MachineKeyHex: hex.EncodeToString(pub),
			IssuedAtMs: issued, ExpiresAtMs: expires,
		}, controlws.DomainDeviceCert, "authority", signer)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	pub := key.Public().(ed25519.PublicKey)
	old := sign(pub, now-2000, now+60000)
	newer := sign(pub, now-1000, now+120000)
	expired := sign(pub, now-3000, now-1)
	wrong := sign(signer.Public().(ed25519.PublicKey), now-500, now+120000)
	for _, tc := range []struct {
		name               string
		disk, inline, want []byte
	}{
		{"first", nil, old, old}, {"renewal", newer, old, newer}, {"profile", old, newer, newer},
		{"expired disk", expired, newer, newer}, {"expired profile", newer, expired, newer},
		{"wrong seed", expired, wrong, nil}, {"future", nil, sign(pub, now+600000, now+720000), nil},
		{"damaged disk", []byte("{"), newer, newer}, {"damaged profile", nil, []byte("{}"), nil},
		{"oversized disk", make([]byte, maxCFCertSize+1), newer, newer},
		{"oversize", nil, make([]byte, maxCFCertSize+1), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := *o
			opts.DeviceCertPath = filepath.Join(t.TempDir(), "cert")
			if tc.disk != nil {
				if err := publishCFFile(opts.DeviceCertPath, tc.disk, false); err != nil {
					t.Fatal(err)
				}
			}
			opts.DeviceCert = tc.inline
			r, err := newCFTailnetRuntime(&opts)
			if err != nil {
				t.Fatal(err)
			}
			err = r.enroll()
			if (err != nil) != (tc.want == nil) {
				t.Fatalf("selection error: %v", err)
			}
			want := tc.want
			if want == nil {
				want = tc.disk
			} else if r.edge == nil || r.recovery == nil || r.deviceCertPath != opts.DeviceCertPath {
				t.Fatal("selected identity not installed")
			}
			got, err := os.ReadFile(opts.DeviceCertPath)
			if string(got) != string(want) || (want == nil && !errors.Is(err, os.ErrNotExist)) {
				t.Fatal("unexpected persisted certificate")
			}
		})
	}
	host := *o
	host.CreateMachineKey = false
	host.DeviceCertPath = filepath.Join(state, "host-cert")
	host.MachineKeyPath = filepath.Join(state, "host-key")
	if err := publishCFFile(o.DeviceCertPath, newer, false); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{host.DeviceCertPath: o.DeviceCertPath, host.MachineKeyPath: o.MachineKeyPath} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(o.MachineKeyPath, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := newCFTailnetRuntime(&host); err != nil {
		t.Fatalf("legacy host with group-readable credentials: %v", err)
	}
	if _, _, err := loadCFControlIdentity(o, time.Now()); err == nil {
		t.Fatal("mobile accepted group-readable credentials")
	}
	if err := os.Chmod(o.MachineKeyPath, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.MachineKeyPath, append([]byte(hex.EncodeToString(key.Seed())), []byte(strings.Repeat(" ", 256))...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newCFTailnetRuntime(&host); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.MachineKeyPath, []byte(hex.EncodeToString(key.Seed())), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.MonotonicStorePath, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	o.DeviceCert = newer
	if _, _, err := loadCFControlIdentity(o, time.Now()); err == nil {
		t.Fatal("damaged counter accepted")
	}
	if err := os.Truncate(o.MonotonicStorePath, 50<<20); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCFControlIdentity(o, time.Now()); err == nil || !strings.Contains(err.Error(), "oversized") {
		t.Fatal("large counter must be rejected before parsing")
	}
}

func TestCFHooksEndpointOrder(t *testing.T) {
	previous := activeCFTailnet.Swap(nil)
	defer activeCFTailnet.Store(previous)
	for _, first := range []bool{true, false} {
		for _, last := range []bool{true, false} {
			cf, err := newCFTailnetRuntime(&option.TailscaleCFTailnetOptions{Mode: "cf_primary",
				CFDerpRegions: []option.TailscaleCFDerpRegion{{RegionID: 1, WSURL: "wss://relay.example"}}})
			if err != nil {
				t.Fatal(err)
			}
			var plain *cfTailnetRuntime
			if first {
				plain.InstallHooks()
			}
			cf.InstallHooks()
			if !first {
				plain.InstallHooks()
			}
			if !last {
				plain.uninstallHooks()
			}
			if _, ok := derphttp.HookWebSocketRegionPolicy.Get()(1, nil, ""); !ok {
				t.Fatal("lost hook")
			}
			cf.uninstallHooks()
			if last {
				plain.uninstallHooks()
			}
			if activeCFTailnet.Load() != nil {
				t.Fatal("stale hook")
			}
		}
	}
}

func TestCFPublishLocked(t *testing.T) {
	dir := t.TempDir()
	tmp, path := filepath.Join(dir, "tmp"), filepath.Join(dir, "seed")
	for i := range 2 {
		if err := os.WriteFile(tmp, []byte{byte(i)}, 0600); err != nil {
			t.Fatal(err)
		}
		err := publishCFLocked(tmp, path)
		if i == 0 && err != nil || i == 1 && !errors.Is(err, os.ErrExist) {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	if raw, err := os.ReadFile(path); err != nil || len(raw) != 1 || raw[0] != 0 {
		t.Fatal("replaced existing file")
	}
}

func TestCFRefusesSharedStorage(t *testing.T) {
	o, _ := mobileOptions(t)
	dir := filepath.Dir(o.MachineKeyPath)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	l := new(enrollmentLog)
	err := ensureCFSeed(o, dir, l.Warn)
	if err == nil || !strings.Contains(err.Error(), "app-private internal storage") || len(l.lines) != 0 {
		t.Fatalf("unsafe storage produced %d log lines, error %v", len(l.lines), err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("wrote identity on shared storage")
	}
}

func TestCFChecksTempBeforeWrite(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Chmod(0660); err != nil {
		t.Fatal(err)
	}
	if err := writeCFTemp(f, []byte("test")); !errors.Is(err, errCFStorage) {
		t.Fatal(err)
	}
	if info, err := f.Stat(); err != nil || info.Size() != 0 {
		t.Fatal("wrote to a shared file")
	}
}

type cfClock struct{ now time.Time }

func (c cfClock) TimeFunc() func() time.Time { return func() time.Time { return c.now } }

func TestCFEnrollmentFailureIsolation(t *testing.T) {
	for _, tc := range []struct {
		name       string
		start, end time.Duration
		want       string
	}{
		{"expired", -time.Hour, -time.Second, "expired"},
		{"future", 5*time.Minute + time.Millisecond, time.Hour, "not yet valid"},
		{"skew", 5 * time.Minute, time.Hour, ""},
		{"damaged", 0, time.Hour, "device_cert"},
		{"foreign", 0, time.Hour, "mismatch"},
		{"lost seed", 0, time.Hour, "refusing to create"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, signer := mobileOptions(t)
			state := filepath.Dir(o.MachineKeyPath)
			if err := ensureCFSeed(o, state, func(...any) {}); err != nil {
				t.Fatal(err)
			}
			pub, err := os.ReadFile(o.MachineKeyPath + ".public")
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(1800000000, 0)
			if tc.name == "foreign" {
				pub = []byte(strings.Repeat("0", 64))
			}
			env, err := controlws.SignEnvelope(controlws.DeviceCert{
				Version: 1, StableID: "client", Generation: 1, AuthEpoch: 1, MachineKeyHex: string(pub),
				IssuedAtMs: uint64(now.Add(tc.start).UnixMilli()), ExpiresAtMs: uint64(now.Add(tc.end).UnixMilli()),
			}, controlws.DomainDeviceCert, "auth", signer)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "damaged" {
				raw = []byte("{")
			}
			if tc.name == "lost seed" {
				if err := os.Remove(o.MachineKeyPath); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(o.DeviceCertPath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			r, err := newCFTailnetRuntime(o)
			if err != nil {
				t.Fatal(err)
			}
			logger := &enrollmentLog{ContextLogger: log.NewNOPFactory().Logger()}
			ctx := service.ContextWith[ntp.TimeService](context.Background(), cfClock{now})
			ep := &Endpoint{ctx: ctx, network: cfStartNetwork{}, cfTailnet: r, logger: logger, server: &tsnet.Server{Dir: state}, taildrop: &taildropManager{directory: state}}
			scope := adapter.NewScope(ctx, logger)
			defer scope.Close()
			if err := ep.Start(adapter.StartStateInitialize, scope); err != nil {
				t.Fatal(err)
			}
			if err := ep.Start(adapter.StartStateStart, scope); err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if ep.AwaitingCertificate() || ep.server.ControlClientGetter == nil {
					t.Fatal("did not honor context time and allowed skew")
				}
				return
			}
			for _, stage := range adapter.ListStartStages[2:] {
				if err := ep.Start(stage, scope); err != nil {
					t.Fatal(err)
				}
			}
			if !ep.AwaitingCertificate() || ep.started.Load() || !strings.Contains(strings.Join(logger.lines, " "), tc.want) {
				t.Fatalf("expected offline with %q, got %v", tc.want, logger.lines)
			}
			if tc.name == "lost seed" {
				if _, err := os.Stat(o.MachineKeyPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("seed regenerated")
				}
			}
		})
	}
}

func TestCFExistingSeedDirectory(t *testing.T) {
	for _, mode := range []os.FileMode{0755, 0750, 0555} {
		t.Run(mode.String(), func(t *testing.T) {
			o, signer := mobileOptions(t)
			dir := filepath.Dir(o.MachineKeyPath)
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			pub, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(o.MachineKeyPath, []byte(hex.EncodeToString(key.Seed())), 0600); err != nil {
				t.Fatal(err)
			}
			now := uint64(time.Now().UnixMilli())
			env, err := controlws.SignEnvelope(controlws.DeviceCert{
				Version: 1, StableID: "client", Generation: 1, AuthEpoch: 1, MachineKeyHex: hex.EncodeToString(pub),
				IssuedAtMs: now, ExpiresAtMs: now + 3600000,
			}, controlws.DomainDeviceCert, "auth", signer)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(env)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(o.DeviceCertPath, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(dir, 0700) })
			if err := ensureCFSeed(o, dir, func(...any) { t.Fatal("logged a provisioned key") }); err != nil {
				t.Fatal(err)
			}
			if edge, _, err := loadCFControlIdentity(o, time.Now()); err != nil || edge == nil {
				t.Fatalf("existing identity unavailable: %v", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 2 {
				t.Fatal("modified provisioned directory")
			}
		})
	}
}

func TestCFExistingReadOnlySeedWithoutReceipt(t *testing.T) {
	o, _ := mobileOptions(t)
	dir := filepath.Dir(o.MachineKeyPath)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.MachineKeyPath, []byte(strings.Repeat("a", 64)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0700) })
	if err := ensureCFSeed(o, dir, func(...any) {}); err != nil {
		t.Fatal(err)
	}
}
