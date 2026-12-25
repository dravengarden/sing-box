//go:build with_gvisor

package tailscale

import (
	"context"
	"net"
	"os"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/tailscale/recoveryipc"
)

func (r *cfRecovery) startSocket(scope *adapter.Scope, logger log.ContextLogger) error {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: r.socket, Net: "unix"})
	if err != nil {
		return err
	}
	if err = os.Chmod(r.socket, 0600); err != nil {
		ln.Close()
		return err
	}
	done := make(chan struct{})
	ctx := scope.Context()
	// Serialize requests to bound memory to one complete snapshot.
	go func() {
		defer close(done)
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
	}()
	scope.Add(func() error { err := ln.Close(); <-done; return err })
	return nil
}
