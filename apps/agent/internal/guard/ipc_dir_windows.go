//go:build windows

package guard

// Windows pipe namespace access is enforced by the per-instance SDDL in ipc.
func prepareGuardDirectory(_ string) error { return nil }
