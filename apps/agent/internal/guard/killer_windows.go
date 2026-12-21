//go:build windows

package guard

// A Toolhelp snapshot can confirm that another process exists, not that it
// terminated this child. Without a trustworthy event tying the two together,
// retain the child exit code but leave the sender unidentified.
func detectKiller(_ int, signalOrAction string) KillerEvidence {
	return KillerEvidence{Reason: formatOfflineReason(signalOrAction, "", 0)}
}
