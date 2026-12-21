package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/guard"
	"sentinel-inspect/agent/internal/protection"
)

func TestAuthorizedExitUsesRestartPreventingStatus(t *testing.T) {
	if got := exitCode(guard.ErrAuthorizedExit); got != 42 {
		t.Fatalf("authorized exit code = %d", got)
	}
	if got := exitCode(guard.ErrHostShutdown); got != 43 {
		t.Fatalf("host shutdown exit code = %d", got)
	}
	if got := exitCode(nil); got != 0 {
		t.Fatalf("normal exit code = %d", got)
	}
	if got := exitCode(errors.New("failure")); got != 1 {
		t.Fatalf("failure exit code = %d", got)
	}
}

func TestGuardPrivateDirectoriesCannotNestInsideAgentState(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "AgentState")
	if !directoriesOverlap(filepath.Join(parent, "guard"), parent) {
		t.Fatal("Guard key inside Agent state was accepted")
	}
	if !directoriesOverlap(parent, filepath.Join(parent, "child")) {
		t.Fatal("Agent state inside Guard key tree was accepted")
	}
	if directoriesOverlap(parent, filepath.Join(filepath.Dir(parent), "SentinelGuard")) {
		t.Fatal("disjoint private state was rejected")
	}
}

func TestGuardAuditRejectsUntrustedCustomDirectory(t *testing.T) {
	if err := validateGuardAuditAncestry(filepath.Join(t.TempDir(), "guard.wal")); err == nil {
		t.Fatal("Guard accepted a WAL and session sidecar in an arbitrary writable directory")
	}
}

func testGuardAudit(t *testing.T) *auditlog.Log {
	t.Helper()
	audit, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.wal"), "qa-guard", bytes.Repeat([]byte{0x61}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = audit.Close() })
	return audit
}

func TestHostShutdownCannotBypassSharedSupervisorRecorder(t *testing.T) {
	audit := testGuardAudit(t)
	var reports atomic.Int32
	report := func(context.Context, auditlog.Event) error { reports.Add(1); return nil }
	if err := recordGuardStop(audit, report, protection.HostShutdown, "bypass attempt"); err == nil {
		t.Fatal("host shutdown bypassed the once-only signed supervisor recorder")
	}
	events, err := audit.Events()
	if err != nil || len(events) != 0 || reports.Load() != 0 {
		t.Fatalf("bypass produced an unaudited report or duplicate WAL: events=%d reports=%d err=%v", len(events), reports.Load(), err)
	}
}

func TestUnexpectedStopRetainsAsynchronousReport(t *testing.T) {
	audit := testGuardAudit(t)
	started := make(chan auditlog.Event, 1)
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		recordGuardStop(audit, func(_ context.Context, event auditlog.Event) error {
			started <- event
			<-release
			return nil
		}, protection.UnexpectedStop, "terminated")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("unexpected stop report became synchronous")
	}
	select {
	case event := <-started:
		if event.EventType != "abnormal_exit_attempt" || event.Sequence != 1 {
			t.Fatalf("unexpected report: type=%q seq=%d", event.EventType, event.Sequence)
		}
	case <-time.After(time.Second):
		t.Fatal("unexpected stop report was not dispatched")
	}
	close(release)
	events, err := audit.Events()
	if err != nil || len(events) != 1 || events[0].EventType != "abnormal_exit_attempt" {
		t.Fatalf("unexpected stop WAL missing: count=%d err=%v", len(events), err)
	}
}

func TestAuthorizedStopNeverReportsAndAppendFailureCannotReport(t *testing.T) {
	audit := testGuardAudit(t)
	var reports atomic.Int32
	report := func(context.Context, auditlog.Event) error { reports.Add(1); return nil }
	recordGuardStop(audit, report, protection.AuthorizedStop, "authorized")
	events, err := audit.Events()
	if err != nil || len(events) != 1 || events[0].EventType != "exit_authorized" || reports.Load() != 0 {
		t.Fatalf("authorized stop changed report behavior: count=%d reports=%d err=%v", len(events), reports.Load(), err)
	}
	if err := audit.Close(); err != nil {
		t.Fatal(err)
	}
	if err := recordGuardStop(audit, report, protection.HostShutdown, "unpersisted"); err == nil {
		t.Fatal("failed signed WAL append was not surfaced")
	}
	if reports.Load() != 0 {
		t.Fatal("shutdown was reported without a signed WAL append")
	}
}
