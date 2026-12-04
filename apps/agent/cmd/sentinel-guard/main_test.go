package main

import (
	"errors"
	"testing"

	"sentinel-inspect/agent/internal/guard"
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
