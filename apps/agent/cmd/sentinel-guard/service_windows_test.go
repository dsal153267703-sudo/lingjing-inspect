//go:build windows

package main

import (
	"context"
	"testing"
	"time"

	"sentinel-inspect/agent/internal/guard"
	"golang.org/x/sys/windows/svc"
)

type serviceResult struct {
	specific bool
	code     uint32
}

func TestGuardServiceRefusesSCMStopUntilAuthenticatedPermit(t *testing.T) {
	requests := make(chan svc.ChangeRequest, 2)
	status := make(chan svc.Status, 4)
	ended := make(chan error, 1)
	audits := make(chan string, 2)
	h := &guardService{
		run:   func(context.Context) error { return <-ended },
		audit: func(kind, action string) { audits <- kind + ":" + action },
	}
	result := make(chan serviceResult, 1)
	go func() { specific, code := h.Execute(nil, requests, status); result <- serviceResult{specific, code} }()
	select {
	case started := <-status:
		if started.State != svc.Running {
			t.Fatalf("initial status: %+v", started)
		}
	case <-time.After(time.Second):
		t.Fatal("service did not start")
	}
	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	select {
	case observed := <-audits:
		if observed != "tamper_detected:unauthorized Windows SCM stop" {
			t.Fatalf("wrong audit: %s", observed)
		}
	case <-time.After(time.Second):
		t.Fatal("missing unauthorized stop audit")
	}
	select {
	case state := <-status:
		if state.State != svc.Running {
			t.Fatalf("SCM stop should be refused: %+v", state)
		}
	case <-time.After(time.Second):
		t.Fatal("service did not remain running")
	}
	select {
	case result := <-result:
		t.Fatalf("service exited without permit: %+v", result)
	default:
	}
	ended <- guard.ErrAuthorizedExit
	select {
	case state := <-status:
		if state.State != svc.StopPending {
			t.Fatalf("authorized stop status: %+v", state)
		}
	case <-time.After(time.Second):
		t.Fatal("missing stop-pending state")
	}
	select {
	case result := <-result:
		if result.specific || result.code != 0 {
			t.Fatalf("SCM recovery would restart authorized exit: %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("service did not finish")
	}
}

func TestGuardServiceShutdownReportsHostShutdown(t *testing.T) {
	requests := make(chan svc.ChangeRequest, 1)
	status := make(chan svc.Status, 3)
	audits := make(chan string, 1)
	h := &guardService{run: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }, audit: func(kind, _ string) { audits <- kind }}
	result := make(chan serviceResult, 1)
	go func() { specific, code := h.Execute(nil, requests, status); result <- serviceResult{specific, code} }()
	<-status
	requests <- svc.ChangeRequest{Cmd: svc.PreShutdown}
	select {
	case kind := <-audits:
		if kind != "host_shutdown" {
			t.Fatalf("wrong audit: %s", kind)
		}
	case <-time.After(time.Second):
		t.Fatal("missing host shutdown audit")
	}
	select {
	case result := <-result:
		if result.specific || result.code != 0 {
			t.Fatalf("shutdown status: %+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown did not stop service")
	}
}
