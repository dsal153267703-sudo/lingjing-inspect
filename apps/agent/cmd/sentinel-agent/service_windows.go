//go:build windows

package main

import (
	"context"

	"golang.org/x/sys/windows/svc"
	"sentinel-inspect/agent/internal/bootid"
	"sentinel-inspect/agent/internal/protection"
)

func prepareControlDir(_ string, _ uint32) error { return nil }

func currentBootID() (string, error) { return bootid.Current() }

func platformRun(a *agent) error {
	service, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if service {
		return protection.RunService("SentinelAgent", a.run, a.authorized.Load, a.auditStop)
	}
	return a.run(context.Background())
}
