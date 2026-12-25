//go:build with_gvisor && (linux || darwin)

package tailscale

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/tailscale/recoveryipc"
	"golang.org/x/sys/unix"
)

func lockDirectory(dir string, wait time.Duration) (unlock func(), err error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(wait); ; time.Sleep(20 * time.Millisecond) {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil
		}
		if err != unix.EWOULDBLOCK && err != unix.EINTR || !time.Now().Before(deadline) {
			f.Close()
			return nil, err
		}
	}
}

// Serialize cooperating starters while checking and replacing an abandoned
// socket. Never interpret a timeout, permission error or full queue as death.
func listenOperator(path string) (*net.UnixListener, func(), error) {
	dir := filepath.Dir(path)
	unlock, err := lockDirectory(dir, 0)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	old, err := os.Lstat(path)
	if err == nil {
		if old.Mode()&os.ModeSocket == 0 || old.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return nil, nil, os.ErrExist
		}
		conn, dialErr := net.DialTimeout("unix", path, 250*time.Millisecond)
		if dialErr == nil {
			conn.Close()
			return nil, nil, os.ErrExist
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return nil, nil, dialErr
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, err
	}

	// Never change the process-wide umask. Bind out of reach of other users
	// and publish the 0600 inode with a no-replace link.
	tmp, err := os.MkdirTemp(dir, ".op-")
	if err != nil {
		return nil, nil, err
	}
	defer os.Remove(tmp)
	name := filepath.Join(tmp, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
	if err != nil {
		return nil, nil, err
	}
	ln.SetUnlinkOnClose(false)
	defer os.Remove(name)
	published := false
	defer func() {
		if !published {
			ln.Close()
		}
	}()
	if err = os.Chmod(name, 0600); err != nil {
		return nil, nil, err
	}
	inode, err := os.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if old != nil {
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(old, current) {
			return nil, nil, os.ErrExist
		}
		if err = os.Remove(path); err != nil {
			return nil, nil, err
		}
	}
	if err = os.Link(name, path); err != nil {
		return nil, nil, err
	}
	published = true
	return ln, func() {
		ln.Close()
		// Another daemon may be replacing the closed socket right now. Without
		// the lock leave the file, the next start replaces it as abandoned.
		unlock, err := lockDirectory(dir, time.Second)
		if err != nil {
			return
		}
		defer unlock()
		if current, err := os.Lstat(path); err == nil && os.SameFile(inode, current) {
			os.Remove(path)
		}
	}, nil
}

func (r *cfRecovery) startSocket(scope *adapter.Scope, logger log.ContextLogger) {
	done := make(chan struct{})
	ctx := scope.Context()
	go func() {
		defer close(done)
		warned := false
		for ctx.Err() == nil {
			ln, cleanup, err := listenOperator(r.socket)
			if err == nil {
				warned = false
				logger.Info("cf_tailnet recovery operator socket ready")
				r.serveOperator(ctx, ln, logger)
				cleanup()
			}
			if ctx.Err() != nil {
				return
			}
			if !warned {
				logger.Warn("cf_tailnet recovery operator socket unavailable, retrying")
				warned = true
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()
	scope.Add(func() error { <-done; return nil })
}

// Serialize requests to bound memory to one complete snapshot.
func (r *cfRecovery) serveOperator(ctx context.Context, ln *net.UnixListener, logger log.ContextLogger) {
	stopListener := context.AfterFunc(ctx, func() { ln.Close() })
	defer stopListener()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		c := r.client.Load()
		if c == nil || recoveryipc.Serve(conn, c) != nil {
			logger.Warn("cf_tailnet recovery operator request failed")
		} else {
			logger.Info("cf_tailnet recovery operator request completed")
		}
		stop()
		conn.Close()
	}
}

func canWriteMirror(dir string) bool {
	return unix.Access(dir, unix.W_OK|unix.R_OK|unix.X_OK) == nil
}
