package protection

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestWaitForHostShutdownAcceptsOnlyObservedOSState(t *testing.T) {
	var observed atomic.Bool
	go func() {
		time.Sleep(30 * time.Millisecond)
		observed.Store(true)
	}()
	if !waitForHostShutdown(context.Background(), observed.Load, func() bool { return false }, 250*time.Millisecond) {
		t.Fatal("missed trusted logind shutdown notification during SIGTERM race")
	}
	var probes int
	if !waitForHostShutdown(context.Background(), nil, func() bool {
		probes++
		return probes == 3
	}, 250*time.Millisecond) {
		t.Fatal("missed systemd stopping state during SIGTERM race")
	}
	if waitForHostShutdown(context.Background(), nil, func() bool { return false }, 60*time.Millisecond) {
		t.Fatal("ordinary service stop was treated as host shutdown")
	}
}

func TestWaitForHostShutdownCancellationFailsClosed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitForHostShutdown(ctx, nil, func() bool { return false }, time.Second) {
		t.Fatal("canceled probe treated ordinary stop as shutdown")
	}
}
