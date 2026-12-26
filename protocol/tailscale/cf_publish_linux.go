//go:build with_gvisor && linux && !android

package tailscale

import "golang.org/x/sys/unix"

func publishCFExclusive(tmp, path string) error {
	err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE)
	switch err {
	case unix.ENOSYS, unix.EINVAL, unix.EOPNOTSUPP:
		return publishCFLocked(tmp, path)
	default:
		return err
	}
}
