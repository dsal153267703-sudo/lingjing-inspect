//go:build windows

package auditlog

// Windows does not expose the same portable directory fsync semantics. The
// WAL and checkpoint files themselves remain individually flushed there.
func syncParentDirectory(_ string) error { return nil }
