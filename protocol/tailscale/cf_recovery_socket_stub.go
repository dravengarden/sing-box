//go:build with_gvisor && !linux && !darwin

package tailscale

import (
	"os"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
)

// newCFRecovery rejects control_socket on these platforms.
func (*cfRecovery) startSocket(*adapter.Scope, log.ContextLogger) {}

func canWriteMirror(dir string) bool {
	f, err := os.CreateTemp(dir, ".probe-")
	if err != nil {
		return false
	}
	err = f.Close()
	return os.Remove(f.Name()) == nil && err == nil
}

// Seed publication still uses a no-replace link on platforms without flock.
func lockDirectory(string, time.Duration) (func(), error) {
	return func() {}, nil
}
