//go:build with_gvisor && linux && !android

package tailscale

import (
	"bytes"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// Moving both the seed and receipt into place works on filesystems where
// creating a second hard link to a file is forbidden.
func TestCFSeedPublishedByRename(t *testing.T) {
	o, _ := mobileOptions(t)
	dir := filepath.Dir(o.MachineKeyPath)
	if err := mkdirCFDir(dir); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err := unix.InotifyAddWatch(fd, dir, unix.IN_MOVED_TO); err != nil {
		t.Fatal(err)
	}
	if err := ensureCFSeed(o, dir, func(...any) {}); err != nil {
		t.Fatal(err)
	}
	var events [1024]byte
	n, err := unix.Read(fd, events[:])
	if err != nil || !bytes.Contains(events[:n], []byte("seed\x00")) || !bytes.Contains(events[:n], []byte("seed.public\x00")) {
		t.Fatalf("expected two rename events, got %d bytes, %v", n, err)
	}
}
