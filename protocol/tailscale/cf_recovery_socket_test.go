//go:build with_gvisor && (linux || darwin)

package tailscale

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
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
	if err = r.startSocket(scope, logger); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(r.socket)
	if err != nil || fi.Mode().Perm() != 0600 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatal("bad socket mode", err)
	}
	if err = r.startSocket(scope, logger); err == nil {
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
