//go:build linux

package guard

// Linux Wait4 proves the exit signal, but /proc does not expose the sender of
// an already delivered signal. Never accuse a merely coexisting tray, shell,
// task manager, or service process.
func detectKiller(_ int, signalOrAction string) KillerEvidence {
	return KillerEvidence{Reason: formatOfflineReason(signalOrAction, "", 0)}
}
