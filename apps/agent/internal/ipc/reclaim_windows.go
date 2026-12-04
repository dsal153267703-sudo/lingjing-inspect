//go:build windows

package ipc

// Windows named pipes have no persistent pathname to reclaim after a kill.
func ReclaimStaleSocket(_ string, _ uint32) error { return nil }
