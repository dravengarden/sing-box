//go:build with_gvisor && (linux || darwin)

package tailscale

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"github.com/sagernet/tailscale/tsnet"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/tailscale/recoveryipc"
	"github.com/sagernet/tailscale/control/controlclient"
	"github.com/sagernet/tailscale/control/controlws"
	"github.com/sagernet/tailscale/types/key"
)

func TestCFRecoverySocket(t *testing.T) {
	dir := t.TempDir()
	// Keep the name below Darwin's sockaddr_un limit even with a long TMPDIR.
	socketDir, err := os.MkdirTemp("/tmp", "cf-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(socketDir)
	r := &cfRecovery{
		socket: filepath.Join(socketDir, "op"),
		config: controlws.RecoveryConfig{HawkID: "hawk", Port: 8723, MirrorDir: filepath.Join(dir, "mirror"), PublicationDir: t.TempDir()},
	}
	rootPub, root, _ := ed25519.GenerateKey(nil)
	recPub, rec, _ := ed25519.GenerateKey(nil)
	authPub, _, _ := ed25519.GenerateKey(nil)
	pub, priv, _ := ed25519.GenerateKey(nil)
	cv, err := controlws.NewClientVerifier(rootPub, authPub, filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	machine := hex.EncodeToString(pub)
	edge := &controlws.EdgeClient{
		MachinePriv: priv,
		ParsedCert:  &controlws.DeviceCert{StableID: "hawk", Generation: 1, AuthEpoch: 1, MachineKeyHex: machine},
		DeviceCert:  &controlws.SignedEnvelope{},
	}
	telemetryPath := filepath.Join(dir, "events")
	c, err := controlws.NewControlClient(
		controlclient.Options{SkipStartForTests: true, DiscoPublicKey: key.NewDisco().Public()},
		controlws.ControlClientConfig{Edge: edge, Verifier: cv, Recovery: &r.config, Telemetry: controlws.NewTelemetryRecorder(telemetryPath, 0)},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Shutdown()
	r.client.Store(c)
	logger := log.NewNOPFactory().Logger()
	scope := adapter.NewScope(t.Context(), logger)
	defer scope.Close()
	r.startSocket(scope, logger)
	waitForSocket(t, r.socket)
	fi, err := os.Stat(r.socket)
	if err != nil || fi.Mode().Perm() != 0600 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatal("bad socket mode", err)
	}
	if _, _, err = listenOperator(r.socket); err == nil {
		t.Fatal("replaced an active socket")
	}
	ms := uint64(time.Now().UnixMilli())
	del, err := controlws.SignEnvelope(controlws.RecoveryDelegation{
		Version: 1, TrustEpoch: 2, RecoverySignerKeyID: "rec",
		RecoveryVerifyingKeyHex: hex.EncodeToString(recPub), IssuedAtMs: ms - 1000, ExpiresAtMs: ms + 86400000,
	}, controlws.DomainRecoveryDelegation, "root", root)
	if err != nil {
		t.Fatal(err)
	}
	p := controlws.SecurityProjection{
		Version: 1, TrustEpoch: 2, PolicyRevision: 2, IssuedAtMs: ms, NotAfterMs: ms + 3600000,
		Devices: []controlws.AuthoritativeDevice{{StableID: "hawk", MachineKeyHex: machine, Generation: 1, AuthEpoch: 1, IPv4: "100.64.10.1"}},
	}
	proj, err := controlws.SignEnvelope(p, controlws.DomainProjection, "rec", rec)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"projection": proj, "delegation": del})
	if _, err = recoveryipc.Request(r.socket, recoveryipc.Import, raw); err != nil {
		t.Fatal(err)
	}
	files, err := recoveryipc.Request(r.socket, recoveryipc.Snapshot, nil)
	if err != nil || len(files) != 1 {
		t.Fatal("snapshot", err)
	}
	for _, data := range files {
		if !bytes.Contains(data, []byte(proj.SignatureHex)) {
			t.Fatal("wrong snapshot")
		}
	}
	out, err := recoveryipc.Request(r.socket, recoveryipc.Export, nil)
	if err != nil || !bytes.Contains(out["runtime.json"], []byte("runtime_update")) {
		t.Fatal("export", err)
	}
	for _, bad := range [][]byte{[]byte("/etc/passwd"), append(out["runtime.json"], bytes.Repeat([]byte(" "), 16<<10)...), make([]byte, recoveryipc.MaxBytes+1)} {
		if _, err = recoveryipc.Request(r.socket, recoveryipc.Import, bad); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
	events, err := os.ReadFile(telemetryPath)
	if err != nil || !bytes.Contains(events, []byte("control_projection_verified")) {
		t.Fatal("missing recovery telemetry", err)
	}
	for _, sensitive := range []string{machine, hex.EncodeToString(priv.Seed()), proj.SignatureHex, del.SignatureHex, "machine_key_hex", "payload"} {
		if bytes.Contains(events, []byte(sensitive)) {
			t.Fatal("sensitive recovery telemetry")
		}
	}
	conn, err := net.Dial("unix", r.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = scope.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(r.socket); !os.IsNotExist(err) {
		t.Fatal("socket left behind")
	}
}

func waitForSocket(t *testing.T, path string) {
	t.Helper()
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSocket != 0 {
			return
		}
	}
	t.Fatal("socket did not appear")
}

func TestOperatorCrash(t *testing.T) {
	if path := os.Getenv("SING_BOX_TEST_CRASH_SOCKET"); path != "" {
		ln, _, err := listenOperator(path)
		if err != nil {
			t.Fatal(err)
		}
		ln.Accept()
		return
	}
	dir, err := os.MkdirTemp("/tmp", "sb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "control")
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestOperatorCrash$")
	cmd.Env = append(os.Environ(), "SING_BOX_TEST_CRASH_SOCKET="+path)
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	waitForSocket(t, path)
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if cmd.Wait() == nil {
		t.Fatal("expected killed child")
	}
	old, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	_, cleanup, err := listenOperator(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	now, err := os.Lstat(path)
	if err != nil || os.SameFile(old, now) || now.Mode().Perm() != 0600 {
		t.Fatal("socket not replaced privately")
	}
}

func TestOperatorUnavailablePaths(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "control")
	if err = os.WriteFile(path, []byte("keep me"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = listenOperator(path); err == nil {
		t.Fatal("regular file replaced")
	}
	r := &cfRecovery{socket: path, config: controlws.RecoveryConfig{HawkID: "hawk", Port: 8723, MirrorDir: path + "/mirror", PublicationDir: path + "/publication"}}
	ep := Endpoint{cfTailnet: &cfTailnetRuntime{recovery: r}, server: &tsnet.Server{}, logger: log.NewNOPFactory().Logger()}
	scope := adapter.NewScope(t.Context(), ep.logger)
	defer scope.Close()
	if err = ep.startRecovery(scope, &testTunnel{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if got, err := os.ReadFile(path); err != nil || string(got) != "keep me" {
		t.Fatal("regular file changed")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	waitForSocket(t, path)
}

func TestOperatorPreservesLiveProcess(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "socket")
	ln, cleanup, err := listenOperator(path)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, _, err = listenOperator(path); err == nil {
		t.Fatal("live socket replaced")
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ln.SetDeadline(time.Now().Add(time.Second))
	for range 2 {
		accepted, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		accepted.Close()
	}
}

func TestOperatorCleanupTakesLock(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "socket")
	for _, busy := range []bool{true, false} {
		_, cleanup, err := listenOperator(path)
		if err != nil {
			t.Fatal(err)
		}
		// Another daemon is between its check and its replacement.
		unlock, err := lockDirectory(dir, 0)
		if err != nil {
			t.Fatal(err)
		}
		if !busy {
			time.AfterFunc(100*time.Millisecond, unlock)
		}
		started := time.Now()
		cleanup()
		if time.Since(started) > 3*time.Second {
			t.Fatal("unbounded wait for the lock")
		}
		if _, err = os.Lstat(path); busy != (err == nil) {
			t.Fatalf("lock held=%v, socket: %v", busy, err)
		}
		if busy {
			unlock()
		}
	}
}
