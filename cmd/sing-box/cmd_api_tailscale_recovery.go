//go:build linux || darwin

package main

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/sagernet/sing-box/protocol/tailscale/recoveryipc"

	"github.com/spf13/cobra"
)

func init() {
	var socket string
	recovery := &cobra.Command{
		Use:   "recovery",
		Short: "Manage CF tailnet recovery over a local socket",
	}
	recovery.PersistentFlags().StringVar(&socket, "socket", "", "Local recovery control socket")
	_ = recovery.MarkPersistentFlagRequired("socket")
	recovery.AddCommand(
		&cobra.Command{
			Use:   "import FILE",
			Short: "Import a bundle, runtime snapshot or update",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				f, err := os.Open(args[0])
				if err != nil {
					return err
				}
				defer f.Close()
				data, err := recoveryipc.ReadInput(f)
				if err != nil {
					return err
				}
				_, err = recoveryipc.Request(socket, recoveryipc.Import, data)
				return err
			},
		},
		&cobra.Command{
			Use:   "snapshot DIR",
			Short: "Copy Hawk's mirror to a new private state directory",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				files, err := recoveryipc.Request(socket, recoveryipc.Snapshot, nil)
				if err != nil {
					return err
				}
				return saveRecoverySnapshot(args[0], files)
			},
		},
		&cobra.Command{
			Use:   "export FILE",
			Short: "Save this node's signed runtime update to a new file",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				files, err := recoveryipc.Request(socket, recoveryipc.Export, nil)
				if err != nil {
					return err
				}
				return writeRecoveryFile(args[0], files["runtime.json"])
			},
		})
	commandAPITailscale.AddCommand(recovery)
}

func saveRecoverySnapshot(dir string, files map[string][]byte) error {
	// A trailing slash would put the temporary directory inside dir.
	if dir != "" {
		dir = filepath.Clean(dir)
	}
	if dir == "" || dir == "." || dir == string(filepath.Separator) {
		return errors.New("snapshot needs the name of a new directory")
	}
	// Never expose a partial --state directory to the offline signer.
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".snapshot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for name, data := range files {
		if err := writeRecoveryFile(filepath.Join(tmp, name), data); err != nil {
			return err
		}
	}
	return os.Rename(tmp, dir)
}

func writeRecoveryFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}
