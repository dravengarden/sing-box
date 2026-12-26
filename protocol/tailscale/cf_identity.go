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
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/tailscale/control/controlws"
)

var errCFPending = errors.New("cf_tailnet offline: awaiting device certificate")

func resolveCFPaths(ctx context.Context, src *option.TailscaleCFTailnetOptions) *option.TailscaleCFTailnetOptions {
	if src == nil {
		return nil
	}
	resolve := func(path string) string {
		if path == "" {
			return ""
		}
		return filemanager.BasePath(ctx, os.ExpandEnv(path))
	}
	o := *src
	o.MachineKeyPath = resolve(o.MachineKeyPath)
	o.DeviceCertPath = resolve(o.DeviceCertPath)
	// controlws derives the LKG cache and disco key paths from this path.
	o.MonotonicStorePath = resolve(o.MonotonicStorePath)
	o.TelemetryLogPath = resolve(o.TelemetryLogPath)
	if src.Watchdog != nil {
		w := *src.Watchdog
		w.ReceiptPath = resolve(w.ReceiptPath)
		o.Watchdog = &w
	}
	if src.Recovery != nil {
		r := *src.Recovery
		r.ControlSocket = resolve(r.ControlSocket)
		r.MirrorDir = resolve(r.MirrorDir)
		r.PublicationDir = resolve(r.PublicationDir)
		o.Recovery = &r
	}
	return &o
}

func cfIdentityKeys(o *option.TailscaleCFTailnetOptions) (ed25519.PublicKey, ed25519.PublicKey, error) {
	if strings.TrimSpace(o.MonotonicStorePath) == "" {
		return nil, nil, errors.New("monotonic_store_path is required when CF control identity is configured")
	}
	auth, err := decodeEd25519PubHex(o.AuthorityPublicKeyHex)
	if err != nil {
		return nil, nil, fmt.Errorf("authority_public_key_hex: %w", err)
	}
	root, err := decodeEd25519PubHex(o.OfflineRootPublicKeyHex)
	if err != nil {
		return nil, nil, fmt.Errorf("offline_root_public_key_hex: %w", err)
	}
	return auth, root, nil
}

func (r *cfTailnetRuntime) enroll(stateDir string, warn func(...any)) error {
	o := r.enrollment
	if o.CreateMachineKey {
		if err := ensureCFSeed(o, stateDir, warn); err != nil {
			return err
		}
	}
	edge, verifier, err := loadCFControlIdentity(o, r.nowFn())
	if err != nil || edge == nil {
		return err
	}
	recovery, err := newCFRecovery(o, edge)
	if err != nil {
		return err
	}
	r.edge, r.verifier, r.recovery = edge, verifier, recovery
	r.enrollment = nil
	return nil
}

var errCFTooLarge = errors.New("file too large")

func readCFFile(path string, limit int64, private bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("expected a regular file")
	}
	if info.Size() > limit {
		return nil, errCFTooLarge
	}
	if private && info.Mode().Perm() != 0600 && info.Mode().Perm() != 0400 {
		return nil, errors.New("machine_key_path must be private (0600 or 0400)")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, errCFTooLarge
	}
	return data, err
}

func readCFSeed(path string) (ed25519.PrivateKey, error) {
	data, err := readCFFile(path, 128, true)
	if err != nil {
		return nil, fmt.Errorf("read machine_key_path: %w", err)
	}
	return decodeCFSeed(data)
}

func decodeCFSeed(data []byte) (ed25519.PrivateKey, error) {
	seed, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("machine_key_path must contain 32-byte hex Ed25519 seed")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Sync each new directory entry as well as the files inside it.
func mkdirCFDir(dir string) error {
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dir)
	if parent == dir {
		return os.ErrNotExist
	}
	if err := mkdirCFDir(parent); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncCFDir(parent)
}

func syncCFDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

var errCFStorage = errors.New("use a dedicated 0700 directory on app-private internal storage that supports 0600 files")

func checkCFTemp(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errCFStorage
	}
	return nil
}

// Emulated storage can silently ignore creation modes. Check an empty
// probe before generating a key, and verify every actual temp file too.
func probeCFStorage(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 {
		return errCFStorage
	}
	f, err := os.CreateTemp(dir, ".cf-probe-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	return checkCFTemp(f)
}

func writeCFTemp(f *os.File, data []byte) error {
	if err := checkCFTemp(f); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

// Seed and receipt writers hold the directory lock across the check and
// publication. A replaceable certificate needs only atomic replacement.
func publishCFFile(path string, data []byte, replace bool) error {
	dir := filepath.Dir(path)
	if err := mkdirCFDir(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".cf-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = writeCFTemp(f, data)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if replace {
		err = os.Rename(f.Name(), path)
	} else {
		err = publishCFExclusive(f.Name(), path)
	}
	if err != nil {
		return err
	}
	return syncCFDir(dir)
}

// publishCFLocked requires the cross-process directory lock. Android apps
// cannot rely on hard links or probe optional syscalls under seccomp.
func publishCFLocked(tmp, path string) error {
	if _, err := os.Lstat(path); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(tmp, path)
}

func ensureCFSeed(o *option.TailscaleCFTailnetOptions, stateDir string, warn func(...any)) error {
	path := o.MachineKeyPath
	dir := filepath.Dir(path)
	if err := mkdirCFDir(dir); err != nil {
		return err
	}
	unlock, err := lockDirectory(dir, time.Second)
	if err != nil {
		return err
	}
	defer unlock()
	marker := path + ".public"
	key, err := readCFSeed(path)
	if errors.Is(err, os.ErrNotExist) {
		state := []string{marker, o.DeviceCertPath, o.MonotonicStorePath,
			o.MonotonicStorePath + ".lkg.json", o.MonotonicStorePath + ".disco",
			filepath.Join(stateDir, "tailscaled.state"), o.TelemetryLogPath}
		if o.Watchdog != nil {
			state = append(state, o.Watchdog.ReceiptPath)
		}
		if o.Recovery != nil {
			state = append(state, o.Recovery.MirrorDir, o.Recovery.PublicationDir, o.Recovery.ControlSocket)
		}
		for _, other := range state {
			if other == "" {
				continue
			}
			if _, err := os.Lstat(other); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("machine_key_path missing with existing or inaccessible state at %s; refusing to create a new identity", other)
			}
		}
		if len(o.DeviceCert) != 0 {
			return errors.New("machine_key_path missing with inline device_cert; refusing to create a new identity")
		}
		if err := probeCFStorage(dir); err != nil {
			return fmt.Errorf("machine_key_path storage check: %w", err)
		}
		_, key, err = ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		if err := publishCFFile(path, []byte(hex.EncodeToString(key.Seed())), false); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	// A crash after seed publication but before the log must resume with
	// that same key. A durable receipt also detects loss before enrollment.
	public := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	receipt, err := readCFFile(marker, 64, false)
	if errors.Is(err, os.ErrNotExist) {
		// A provisioned identity does not need a first-start receipt.
		if _, statErr := os.Lstat(o.DeviceCertPath); len(o.DeviceCert) != 0 || !errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
		warn("cf_tailnet enrollment PUBLIC key (Ed25519 hex): ", public)
		err = publishCFFile(marker, []byte(public), false)
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) {
			// An existing read-only seed can still be used for enrollment.
			return nil
		}
		return err
	}
	if err != nil {
		return err
	}
	if string(receipt) != public {
		return errors.New("machine_key_path does not match its public key receipt")
	}
	return nil
}

const maxCFCertSize = 16 << 10

func parseCFCert(data []byte, auth, machine ed25519.PublicKey) (*controlws.SignedEnvelope, *controlws.DeviceCert, error) {
	if len(data) > maxCFCertSize {
		return nil, nil, errors.New("device_cert too large")
	}
	env, cert, err := decodeCFCert(data, auth)
	if err != nil {
		return nil, nil, err
	}
	if cert.Version != 1 || cert.StableID == "" || cert.ExpiresAtMs <= cert.IssuedAtMs ||
		cert.MachineKeyHex != hex.EncodeToString(machine) {
		return nil, nil, errors.New("invalid device_cert or machine key mismatch")
	}
	return env, cert, nil
}

func decodeCFCert(data []byte, auth ed25519.PublicKey) (*controlws.SignedEnvelope, *controlws.DeviceCert, error) {
	var env controlws.SignedEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, nil, fmt.Errorf("parse device_cert envelope: %w", err)
	}
	if err := controlws.VerifyEnvelope(&env, controlws.DomainDeviceCert, auth); err != nil {
		return nil, nil, fmt.Errorf("verify device_cert signature: %w", err)
	}
	var cert controlws.DeviceCert
	if err := json.Unmarshal(env.Payload, &cert); err != nil {
		return nil, nil, fmt.Errorf("parse device_cert payload: %w", err)
	}
	return &env, &cert, nil
}

// Like controlws, tolerate an issuer ahead of our clock, but never
// extend an expired credential's lifetime.
func checkCFCertTime(cert *controlws.DeviceCert, now uint64) error {
	if cert.IssuedAtMs > now && cert.IssuedAtMs-now > controlws.MaxClockSkewMs {
		return errors.New("device_cert not yet valid; check the clock")
	}
	if now >= cert.ExpiresAtMs {
		return errors.New("device_cert expired; check the clock or supply a renewed certificate")
	}
	return nil
}

// Prefer valid disk credentials on ties. A verified disk certificate pins
// the identity and authorization epoch even after expiry. Unverifiable bytes
// cannot veto a valid inline certificate signed for this seed.
func selectCFCert(o *option.TailscaleCFTailnetOptions, auth, machine ed25519.PublicKey, now uint64) (*controlws.SignedEnvelope, *controlws.DeviceCert, error) {
	raw, diskErr := readCFFile(o.DeviceCertPath, maxCFCertSize, false)
	var env *controlws.SignedEnvelope
	var disk *controlws.DeviceCert
	if diskErr == nil {
		env, disk, diskErr = parseCFCert(raw, auth, machine)
		if diskErr == nil {
			diskErr = checkCFCertTime(disk, now)
		}
	} else if !errors.Is(diskErr, os.ErrNotExist) && !errors.Is(diskErr, errCFTooLarge) {
		// Never overwrite a symlink or inaccessible file as damaged data.
		return nil, nil, fmt.Errorf("read device_cert_path: %w", diskErr)
	}
	if len(o.DeviceCert) == 0 {
		if errors.Is(diskErr, os.ErrNotExist) {
			return nil, nil, nil
		}
		if diskErr != nil {
			return nil, nil, fmt.Errorf("stored device_cert: %w", diskErr)
		}
		return env, disk, nil
	}
	inlineEnv, inline, err := parseCFCert(o.DeviceCert, auth, machine)
	if err == nil {
		err = checkCFCertTime(inline, now)
	}
	if err == nil && (disk == nil || (inline.StableID == disk.StableID &&
		inline.Generation == disk.Generation && inline.AuthEpoch >= disk.AuthEpoch &&
		inline.IssuedAtMs > disk.IssuedAtMs)) {
		if err := publishCFFile(o.DeviceCertPath, o.DeviceCert, true); err != nil {
			return nil, nil, fmt.Errorf("persist device_cert: %w", err)
		}
		return inlineEnv, inline, nil
	}
	if diskErr == nil {
		return env, disk, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("inline device_cert: %w", err)
	}
	return nil, nil, fmt.Errorf("inline device_cert cannot supersede stored identity: %w", diskErr)
}

func loadCFControlIdentity(o *option.TailscaleCFTailnetOptions, now time.Time) (*controlws.EdgeClient, *controlws.ClientVerifier, error) {
	auth, root, err := cfIdentityKeys(o)
	if err != nil {
		return nil, nil, err
	}
	var key ed25519.PrivateKey
	var env *controlws.SignedEnvelope
	var cert *controlws.DeviceCert
	enrolling := o.CreateMachineKey || len(o.DeviceCert) != 0
	if !enrolling {
		// Preserve the file-only host contract, including group access,
		// symlinks, surrounding whitespace and controlws expiry handling.
		raw, err := os.ReadFile(o.DeviceCertPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read device_cert_path: %w", err)
		}
		env, cert, err = decodeCFCert(raw, auth)
		if err != nil {
			return nil, nil, err
		}
		raw, err = os.ReadFile(o.MachineKeyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("read machine_key_path: %w", err)
		}
		key, err = decodeCFSeed(raw)
		if err != nil {
			return nil, nil, err
		}
	} else {
		// The verifier reads the entire counter file. Reject oversized or
		// non-regular state before asking it to allocate on mobile.
		info, err := os.Lstat(o.MonotonicStorePath)
		if err == nil && (!info.Mode().IsRegular() || info.Size() > 1<<20) {
			return nil, nil, errors.New("invalid or oversized monotonic store")
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		key, err = readCFSeed(o.MachineKeyPath)
		if err != nil {
			return nil, nil, err
		}
	}
	cv, err := controlws.NewClientVerifier(root, auth, o.MonotonicStorePath)
	if err != nil {
		return nil, nil, fmt.Errorf("init monotonic verifier: %w", err)
	}
	if enrolling {
		env, cert, err = selectCFCert(o, auth, key.Public().(ed25519.PublicKey), uint64(now.UnixMilli()))
		if err != nil || env == nil {
			return nil, nil, err
		}
	}
	return &controlws.EdgeClient{
		BaseURL: o.ControlURL, DeviceCert: env, ParsedCert: cert, MachinePriv: key,
	}, cv, nil
}
