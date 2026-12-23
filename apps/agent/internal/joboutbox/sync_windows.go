//go:build windows

package joboutbox

// Windows does not support POSIX directory fsync through os.File.Sync. The
// result file itself is flushed before publication; manager ACK replay remains
// idempotent if the directory operation is recovered after a system crash.
func syncOutboxDirectory(_ string) error { return nil }
