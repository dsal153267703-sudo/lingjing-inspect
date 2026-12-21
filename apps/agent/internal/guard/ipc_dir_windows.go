//go:build windows

package guard

// Windows pipe namespace access is enforced by the per-instance SDDL in ipc.
func prepareGuardDirectory(_ string) error { return nil }

// Windows named pipes have kernel-managed names and restricted DACLs instead
// of a filesystem runtime directory.
func prepareAgentRuntime(_, _ uint32) error { return nil }
