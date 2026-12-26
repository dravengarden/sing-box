//go:build with_gvisor && !linux && !darwin

package tailscale

import (
	"errors"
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

// Without a cross-process lock we cannot safely create a seed.
func lockDirectory(string, time.Duration) (func(), error) {
	return nil, errors.New("create_machine_key requires directory locking on this platform")
}
