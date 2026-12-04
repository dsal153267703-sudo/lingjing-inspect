//go:build linux

package guard

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestWatchReclaimsStaleGuardSocket(t *testing.T) {
	supervisor, address := fixture(t)
	unixAddress, err := net.ResolveUnixAddr("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", unixAddress)
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	mode := os.FileMode(0o600)
	if os.Geteuid() == 0 {
		mode = 0o755 // SIGKILL before Chmod leaves the provisional root socket.
	}
	if err := os.Chmod(address, mode); err != nil {
		_ = stale.Close()
		t.Fatal(err)
	}
	if err := stale.Close(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	type outcome struct {
		accepted bool
		err      error
	}
	result := make(chan outcome, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		accepted, _, err := supervisor.watch(ctx, address, os.Getpid(), exited)
		result <- outcome{accepted, err}
	}()
	connected := false
	for attempts := 0; attempts < 100; attempts++ {
		if Pulse(ctx, address) == nil {
			connected = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !connected {
		t.Fatal("guard did not rebind its stale socket")
	}
	exited <- errors.New("fixture child stopped")
	observed := <-result
	if observed.err != nil || observed.accepted {
		t.Fatalf("watch outcome after stale recovery: %+v", observed)
	}
}
