//go:build with_gvisor && (!linux || android)

package tailscale

func publishCFExclusive(tmp, path string) error {
	return publishCFLocked(tmp, path)
}
