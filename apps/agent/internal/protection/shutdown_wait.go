package protection

import (
	"context"
	"time"
)

// WaitForHostShutdown gives a normal service SIGTERM a bounded opportunity to
// observe logind's shutdown notification or systemd's stopping state. It is
// not used for SIGKILL: those exits still follow the immediate guard path.
// A signal or service stop alone never establishes that the host is shutting
// down, so a failed probe always remains an unexpected stop.
func WaitForHostShutdown(ctx context.Context, observed func() bool, maxWait time.Duration) bool {
	return waitForHostShutdown(ctx, observed, IsHostShuttingDown, maxWait)
}

func waitForHostShutdown(ctx context.Context, observed func() bool, probe func() bool, maxWait time.Duration) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if observed == nil {
		observed = func() bool { return false }
	}
	deadline := time.Now().Add(maxWait)
	for {
		if observed() || probe() {
			return true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		if remaining > 40*time.Millisecond {
			remaining = 40 * time.Millisecond
		}
		timer := time.NewTimer(remaining)
		select {
		case <-ctx.Done():
			timer.Stop()
			return observed()
		case <-timer.C:
		}
	}
}
