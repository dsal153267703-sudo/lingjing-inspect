//go:build linux

package main

import (
	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/guard"
)

// Linux service-manager integration is by the unit's ExecStart and exit 42.
func platformRunGuard(supervisor *guard.Supervisor, log *auditlog.Log) error {
	return runObserved(supervisor, log)
}
