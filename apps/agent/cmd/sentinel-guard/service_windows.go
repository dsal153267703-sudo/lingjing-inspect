//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/guard"
)

const windowsGuardServiceName = "SentinelGuard"

func platformRunGuard(supervisor *guard.Supervisor, log *auditlog.Log) error {
	service, err := svc.IsWindowsService()
	if err != nil {
		return fmt.Errorf("detect Windows guard service: %w", err)
	}
	if !service {
		return runObserved(supervisor, log)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("inspect guard service identity: %w", err)
	}
	if user.User.Sid.String() != "S-1-5-18" {
		return errors.New("SentinelGuard service must run as LocalSystem")
	}
	var hostShutdown atomic.Bool
	supervisor.HostShutdownObserved = hostShutdown.Load
	handler := &guardService{
		run: supervisor.Run,
		audit: func(kind, action string) {
			if kind == "host_shutdown" {
				hostShutdown.Store(true)
				_ = supervisor.RecordHostShutdown(action)
				return
			}
			detail := map[string]any{"source": "guard", "action": action}
			if kind == "tamper_detected" {
				detail["offlineReason"] = "未获管理端授权尝试通过 Windows 服务管理器停止守护服务"
			}
			event, err := log.Append(kind, detail, time.Now())
			if err == nil && kind == "tamper_detected" {
				go func() {
					reportCtx, reportCancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer reportCancel()
					_ = supervisor.Report(reportCtx, event)
				}()
			}
		},
	}
	return svc.Run(windowsGuardServiceName, handler)
}

// guardService lives in Session 0. It never attempts to draw a desktop UI.
// SCM Stop without a consumed permit is audited and refused; the authorized
// child exit returns service success (no Windows recovery restart).
type guardService struct {
	run   func(context.Context) error
	audit func(kind, action string)
}

func (h *guardService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- h.run(ctx) }()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPreShutdown}
	status <- running
	for {
		select {
		case err := <-ended:
			status <- svc.Status{State: svc.StopPending}
			if errors.Is(err, guard.ErrAuthorizedExit) || errors.Is(err, guard.ErrHostShutdown) || errors.Is(err, context.Canceled) {
				return false, 0
			}
			if err != nil {
				h.audit("tamper_detected", "guard supervisor failed: "+err.Error())
			}
			return true, 1
		case req, ok := <-requests:
			if !ok {
				cancel()
				<-ended
				status <- svc.Status{State: svc.StopPending}
				return false, 0
			}
			switch req.Cmd {
			case svc.Interrogate:
				status <- running
			case svc.PreShutdown, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 5000}
				h.audit("host_shutdown", "Windows SCM shutdown")
				cancel()
				<-ended
				return false, 0
			case svc.Stop:
				h.audit("tamper_detected", "unauthorized Windows SCM stop")
				status <- running
			}
		}
	}
}
