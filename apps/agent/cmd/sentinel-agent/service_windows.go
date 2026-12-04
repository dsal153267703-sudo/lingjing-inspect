//go:build windows

package main

import (
	"context"
	"strconv"
	"sync"
	"time"

	"sentinel-inspect/agent/internal/protection"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func prepareControlDir(_ string, _ uint32) error { return nil }

var bootOnce sync.Once
var processBootID string

func currentBootID(fallback string) string {
	bootOnce.Do(func() {
		proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64")
		if err := proc.Find(); err != nil {
			processBootID = fallback
			return
		}
		ticks, _, _ := proc.Call()
		seconds := time.Now().Add(-time.Duration(ticks) * time.Millisecond).Unix()
		processBootID = "windows-" + strconv.FormatInt(seconds/60, 10)
	})
	return processBootID
}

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
