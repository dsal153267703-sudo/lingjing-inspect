//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The pipe is local-only. SYSTEM, Administrators and the service account may
// create instances. Authenticated desktop clients may only read and write.
// In particular, their ACE omits FILE_CREATE_PIPE_INSTANCE (bit 0x4).
const pipePrefix = `\\.\pipe\SentinelAgent-`

func DefaultAddress() string { return pipePrefix + "control" }

var pipeNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)

func pipeName(address string) (string, error) {
	if len(address) < len(pipePrefix) || address[:len(pipePrefix)] != pipePrefix || !pipeNamePattern.MatchString(address[len(pipePrefix):]) {
		return "", errors.New("invalid local named-pipe address")
	}
	return address, nil
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeConn struct {
	*os.File
	name pipeAddr
}

func (c *pipeConn) LocalAddr() net.Addr                { return c.name }
func (c *pipeConn) RemoteAddr() net.Addr               { return c.name }
func (c *pipeConn) SetDeadline(t time.Time) error      { return c.File.SetDeadline(t) }
func (c *pipeConn) SetReadDeadline(t time.Time) error  { return c.File.SetReadDeadline(t) }
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return c.File.SetWriteDeadline(t) }

// PeerPID verifies the client process ID reported by the Windows pipe kernel.
func PeerPID(conn net.Conn) (int, error) {
	pipe, ok := conn.(*pipeConn)
	if !ok {
		return 0, errors.New("peer is not a named-pipe connection")
	}
	var pid uint32
	if err := windows.GetNamedPipeClientProcessId(windows.Handle(pipe.Fd()), &pid); err != nil {
		return 0, err
	}
	if pid == 0 {
		return 0, errors.New("invalid named-pipe client PID")
	}
	return int(pid), nil
}

type pipeListener struct {
	name    string
	sddl    string
	mu      sync.Mutex
	first   windows.Handle
	pending windows.Handle
	closed  bool
}

func newPipe(name, sddl string, first bool) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return 0, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	utf16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	flags := uint32(windows.PIPE_ACCESS_DUPLEX)
	if first {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	return windows.CreateNamedPipe(utf16, flags, windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 8, 4096, 4096, 5000, &sa)
}

// Listen reserves the first pipe instance immediately. This rejects an
// already-existing instance instead of connecting a client to an impostor.
func Listen(address string, _ uint32) (net.Listener, error) {
	name, err := pipeName(address)
	if err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sddl := fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)(A;;0x120183;;;AU)", user.User.Sid.String())
	h, err := newPipe(name, sddl, true)
	if err != nil {
		return nil, err
	}
	return &pipeListener{name: name, sddl: sddl, first: h}, nil
}

func (l *pipeListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	h := l.first
	l.first = 0
	if h == 0 {
		var err error
		h, err = newPipe(l.name, l.sddl, false)
		if err != nil {
			l.mu.Unlock()
			return nil, err
		}
	}
	l.pending = h
	l.mu.Unlock()
	err := windows.ConnectNamedPipe(h, nil)
	l.mu.Lock()
	l.pending = 0
	closed := l.closed
	l.mu.Unlock()
	if closed {
		_ = windows.CloseHandle(h)
		return nil, net.ErrClosed
	}
	if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &pipeConn{File: os.NewFile(uintptr(h), l.name), name: pipeAddr(l.name)}, nil
}

func (l *pipeListener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	first, pending := l.first, l.pending
	l.first = 0
	l.mu.Unlock()
	if first != 0 {
		_ = windows.CloseHandle(first)
	}
	if pending != 0 {
		// Closing a handle on another thread does not cancel a synchronous
		// ConnectNamedPipe. A local client wakes it; Accept sees closed and
		// closes the server-side handle without yielding the connection.
		name, err := windows.UTF16PtrFromString(l.name)
		if err == nil {
			const access = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES | windows.SYNCHRONIZE
			if client, err := windows.CreateFile(name, access, 0, nil, windows.OPEN_EXISTING, 0, 0); err == nil {
				_ = windows.CloseHandle(client)
			}
		}
	}
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr(l.name) }

func Dial(ctx context.Context, address string) (net.Conn, error) {
	name, err := pipeName(address)
	if err != nil {
		return nil, err
	}
	utf16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	for {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		const access = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES | windows.SYNCHRONIZE
		h, openErr := windows.CreateFile(utf16, access, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if openErr == nil {
			return &pipeConn{File: os.NewFile(uintptr(h), name), name: pipeAddr(name)}, nil
		}
		if !errors.Is(openErr, windows.ERROR_PIPE_BUSY) &&
			!(errors.Is(openErr, windows.ERROR_FILE_NOT_FOUND) && time.Since(started) < 500*time.Millisecond) {
			return nil, fmt.Errorf("connect local named pipe: %w", openErr)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
