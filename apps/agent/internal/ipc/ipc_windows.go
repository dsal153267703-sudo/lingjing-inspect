//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"runtime"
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
	return windows.CreateNamedPipe(utf16, flags, windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 16, 4096, 4096, 5000, &sa)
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
	restricted, err := windows.GetCurrentProcessToken().IsRestricted()
	if err != nil {
		return nil, err
	}
	if restricted {
		// Only the deliberately restricted Agent token may create its own
		// desktop-control pipe. The untrusted Agent needs an RC ACE in the
		// restricting-SID pass of Windows access checks; Guard's SYSTEM pipe
		// never receives this ACE and cannot be impersonated by the Agent.
		sddl += "(A;;GA;;;RC)"
	}
	h, err := newPipe(name, sddl, true)
	if err != nil {
		return nil, err
	}
	return &pipeListener{name: name, sddl: sddl, first: h}, nil
}

func (l *pipeListener) Accept() (net.Conn, error) {
	for {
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
				if errors.Is(err, windows.ERROR_PIPE_BUSY) {
					time.Sleep(15 * time.Millisecond)
					continue
				}
				return nil, err
			}
		}
		l.pending = h
		l.mu.Unlock()

		err := windows.ConnectNamedPipe(h, nil)

		l.mu.Lock()
		l.pending = 0
		closed := l.closed
		if !closed && l.first == 0 && (err == nil || errors.Is(err, windows.ERROR_PIPE_CONNECTED)) {
			// Keep a standby instance open before returning the accepted handle so
			// rapid sequential/concurrent clients never hit a zero-instance ENOENT gap.
			if next, nerr := newPipe(l.name, l.sddl, false); nerr == nil {
				l.first = next
			}
		}
		l.mu.Unlock()

		if closed {
			_ = windows.CloseHandle(h)
			return nil, net.ErrClosed
		}
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			_ = windows.CloseHandle(h)
			if errors.Is(err, windows.ERROR_NO_DATA) || errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
				continue
			}
			return nil, err
		}
		return &pipeConn{File: os.NewFile(uintptr(h), l.name), name: pipeAddr(l.name)}, nil
	}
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
	return dialNamedPipe(ctx, address, verifyNamedPipeServer)
}

// A local pipe name and its DACL are not a server identity. A different user
// can reserve the name before the service starts. The verifier runs on the
// connected handle before Exchange writes a password or any JSON bytes.
func verifyNamedPipeServer(pipe windows.Handle, address string) error {
	var expectedRestricted bool
	switch address {
	case DefaultAddress():
		expectedRestricted = true
	case pipePrefix + "guard":
		expectedRestricted = false
	default:
		return errors.New("unrecognized protected named-pipe endpoint")
	}
	return verifyNamedPipeServerIdentity(pipe, expectedRestricted)
}

func verifyNamedPipeServerIdentity(pipe windows.Handle, expectedRestricted bool) error {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(pipe, &pid); err != nil {
		return fmt.Errorf("cannot identify named-pipe server PID: %w", err)
	}
	if pid == 0 {
		return errors.New("named-pipe server PID is zero")
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return verifyNamedPipeKernelObject(pipe, expectedRestricted)
		}
		return fmt.Errorf("cannot inspect named-pipe server process: %w", err)
	}
	defer windows.CloseHandle(process)
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return verifyNamedPipeKernelObject(pipe, expectedRestricted)
		}
		return fmt.Errorf("cannot query named-pipe server token: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("cannot query named-pipe server user: %w", err)
	}
	if user == nil || user.User.Sid == nil {
		return errors.New("named-pipe server user is unavailable")
	}
	restricted, err := token.IsRestricted()
	if err != nil {
		return fmt.Errorf("cannot query named-pipe server restriction: %w", err)
	}
	hasRC := false
	if expectedRestricted && restricted {
		hasRC, err = tokenHasRestrictingSID(token, "S-1-5-12")
		if err != nil {
			return fmt.Errorf("cannot query named-pipe server restricting SIDs: %w", err)
		}
	}
	if !trustedPipeServerIdentity(user.User.Sid.String(), restricted, hasRC, expectedRestricted) {
		return errors.New("named-pipe server is not the protected SYSTEM process")
	}
	return nil
}

// verifyNamedPipeKernelObject authenticates a SYSTEM-owned pipe when a
// non-elevated desktop client (sentinel-tray/sentinel-ctl) or restricted child
// (sentinel-agent) is denied OpenProcessToken on LocalSystem. Standard users
// cannot create a kernel pipe object owned by S-1-5-18.
func verifyNamedPipeKernelObject(pipe windows.Handle, expectedRestricted bool) error {
	sd, err := windows.GetSecurityInfo(pipe, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("cannot inspect named-pipe security descriptor: %w", err)
	}
	defer runtime.KeepAlive(sd)
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || owner.String() != "S-1-5-18" {
		return errors.New("named-pipe server is not the protected SYSTEM process")
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("named-pipe DACL is not protected")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return errors.New("named-pipe DACL unavailable")
	}
	const pipeCreateInstance windows.ACCESS_MASK = 0x00000004
	forbiddenForUsers := pipeCreateInstance | windows.GENERIC_ALL | windows.WRITE_DAC | windows.WRITE_OWNER
	hasRC := false
	for index := uint32(0); index < uint32(dacl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil || ace == nil {
			return errors.New("named-pipe ACE unavailable")
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		switch sid {
		case "S-1-5-18", "S-1-5-32-544":
		case "S-1-5-12":
			hasRC = true
		case "S-1-5-11", "S-1-1-0", "S-1-5-32-545":
			if ace.Mask&forbiddenForUsers != 0 {
				return errors.New("named-pipe DACL grants untrusted instance creation rights")
			}
		default:
			return errors.New("named-pipe server is not the protected SYSTEM process")
		}
	}
	if hasRC != expectedRestricted {
		return errors.New("named-pipe server is not the protected SYSTEM process")
	}
	return nil
}

func trustedPipeServerIdentity(userSID string, restricted, hasRC, expectedRestricted bool) bool {
	if userSID != "S-1-5-18" {
		return false
	}
	if expectedRestricted {
		return restricted && hasRC
	}
	return !restricted
}

func tokenHasRestrictingSID(token windows.Token, sid string) (bool, error) {
	var size uint32
	err := windows.GetTokenInformation(token, windows.TokenRestrictedSids, nil, 0, &size)
	if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || size < uint32(unsafe.Sizeof(windows.Tokengroups{})) || size > 64<<10 {
		return false, fmt.Errorf("restricted SID list size unavailable: %w", err)
	}
	buf := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenRestrictedSids, &buf[0], uint32(len(buf)), &size); err != nil {
		return false, err
	}
	groups := (*windows.Tokengroups)(unsafe.Pointer(&buf[0]))
	offset := unsafe.Offsetof(windows.Tokengroups{}.Groups)
	entrySize := unsafe.Sizeof(windows.SIDAndAttributes{})
	if groups.GroupCount > 64 || uint64(offset)+uint64(groups.GroupCount)*uint64(entrySize) > uint64(size) {
		return false, errors.New("invalid restricted SID list")
	}
	for _, group := range groups.AllGroups() {
		if group.Sid == nil {
			return false, errors.New("invalid restricted SID")
		}
		if group.Sid.String() == sid {
			runtime.KeepAlive(buf)
			return true, nil
		}
	}
	runtime.KeepAlive(buf)
	return false, nil
}

func dialNamedPipe(ctx context.Context, address string, verify func(windows.Handle, string) error) (net.Conn, error) {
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
			if verify != nil {
				if err := verify(h, name); err != nil {
					_ = windows.CloseHandle(h)
					return nil, fmt.Errorf("reject untrusted named-pipe server: %w", err)
				}
			}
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
