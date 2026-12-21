//go:build windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Protocol loopback tests use a same-process fixture, not a SYSTEM service.
// Production Exchange always calls Dial with the OS identity verifier; these
// fixtures isolate message framing from service identity and never disable
// production verification.
func exchangeForTest(ctx context.Context, address string, request Request) (Response, error) {
	return exchangeWithDial(ctx, address, request, func(ctx context.Context, address string) (net.Conn, error) {
		return dialNamedPipe(ctx, address, nil)
	})
}

func TestNamedPipeServerIdentityMatrix(t *testing.T) {
	cases := []struct {
		name                string
		user                string
		restricted, rc, ctl bool
		want                bool
	}{
		{"ordinary user control", "S-1-5-21-1-2-3-1001", true, true, true, false},
		{"SYSTEM unrestricted control", "S-1-5-18", false, false, true, false},
		{"SYSTEM wrong restriction", "S-1-5-18", true, false, true, false},
		{"SYSTEM restricted control", "S-1-5-18", true, true, true, true},
		{"ordinary user guard", "S-1-5-21-1-2-3-1001", false, false, false, false},
		{"restricted SYSTEM guard", "S-1-5-18", true, true, false, false},
		{"SYSTEM guard", "S-1-5-18", false, false, false, true},
	}
	for _, item := range cases {
		if got := trustedPipeServerIdentity(item.user, item.restricted, item.rc, item.ctl); got != item.want {
			t.Errorf("%s: got %v, want %v", item.name, got, item.want)
		}
	}
}

func TestRestrictedSIDInspectionReadsKernelToken(t *testing.T) {
	var parent windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &parent); err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	rc, err := windows.CreateWellKnownSid(windows.WinRestrictedCodeSid)
	if err != nil {
		t.Fatal(err)
	}
	sids := []windows.SIDAndAttributes{{Sid: rc}}
	var restricted windows.Token
	proc := windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")
	ok, _, callErr := proc.Call(
		uintptr(parent), 0, 0, 0, 0, 0,
		uintptr(len(sids)), uintptr(unsafe.Pointer(&sids[0])), uintptr(unsafe.Pointer(&restricted)),
	)
	runtime.KeepAlive(sids)
	runtime.KeepAlive(rc)
	if ok == 0 || restricted == 0 {
		t.Fatalf("CreateRestrictedToken: %v", callErr)
	}
	defer restricted.Close()
	hasRC, err := tokenHasRestrictingSID(restricted, "S-1-5-12")
	if err != nil || !hasRC {
		t.Fatalf("kernel restricted token lacks RC: hasRC=%v err=%v", hasRC, err)
	}
	hasSystem, err := tokenHasRestrictingSID(restricted, "S-1-5-18")
	if err != nil || hasSystem {
		t.Fatalf("kernel restricted token unexpectedly lists SYSTEM: hasSystem=%v err=%v", hasSystem, err)
	}
}

func TestFakeControlPipeReceivesNoSensitiveBytes(t *testing.T) {
	address := fmt.Sprintf("%simpostor-%d-%d", pipePrefix, os.Getpid(), time.Now().UnixNano())
	listener, err := Listen(address, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{})
	received := make(chan int, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- -1
			return
		}
		defer conn.Close()
		close(accepted)
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 64)
		n, _ := conn.Read(buf)
		received <- n
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Even if a fake server is named like a control endpoint, its ordinary
	// process token or lack of Restricted Code cannot pass the verifier.
	conn, err := dialNamedPipe(ctx, address, func(h windows.Handle, _ string) error {
		identityErr := verifyNamedPipeServerIdentity(h, true)
		if identityErr == nil {
			return nil
		}
		// Keep the connected client handle open until the fake listener has
		// completed ConnectNamedPipe. Otherwise Windows may return NO_DATA and
		// Accept retries without ever observing the already-rejected client.
		select {
		case <-accepted:
		case <-ctx.Done():
			return fmt.Errorf("fake server did not accept connected handle: %w", ctx.Err())
		}
		return identityErr
	})
	if conn != nil {
		_ = conn.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "named-pipe server is not the protected SYSTEM process") {
		t.Fatalf("fake pipe was not rejected by the OS token identity check: %v", err)
	}
	select {
	case n := <-received:
		if n != 0 {
			t.Fatalf("fake server received %d bytes before authentication", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fake server did not observe the rejected connection")
	}
}
