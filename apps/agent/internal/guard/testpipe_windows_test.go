//go:build windows

package guard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"sentinel-inspect/agent/internal/ipc"
)

// Guard unit tests listen on random ephemeral names. Bypass the production
// address whitelist only inside this test binary; no test helper is shipped.
func init() { dialGuardPipe = dialRandomTestPipe }

type randomTestPipeAddr string

func (a randomTestPipeAddr) Network() string { return "pipe" }
func (a randomTestPipeAddr) String() string  { return string(a) }

type randomTestPipeConn struct {
	*os.File
	name randomTestPipeAddr
}

func (c *randomTestPipeConn) LocalAddr() net.Addr                { return c.name }
func (c *randomTestPipeConn) RemoteAddr() net.Addr               { return c.name }
func (c *randomTestPipeConn) SetDeadline(t time.Time) error      { return c.File.SetDeadline(t) }
func (c *randomTestPipeConn) SetReadDeadline(t time.Time) error  { return c.File.SetReadDeadline(t) }
func (c *randomTestPipeConn) SetWriteDeadline(t time.Time) error { return c.File.SetWriteDeadline(t) }

func dialRandomTestPipe(ctx context.Context, address string) (net.Conn, error) {
	if !strings.HasPrefix(address, `\\.\pipe\SentinelAgent-test-`) {
		return ipc.Dial(ctx, address)
	}
	name, err := windows.UTF16PtrFromString(address)
	if err != nil {
		return nil, err
	}
	started := time.Now()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		const access = windows.FILE_READ_DATA | windows.FILE_WRITE_DATA | windows.FILE_READ_ATTRIBUTES | windows.FILE_WRITE_ATTRIBUTES | windows.SYNCHRONIZE
		h, err := windows.CreateFile(name, access, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			return &randomTestPipeConn{File: os.NewFile(uintptr(h), address), name: randomTestPipeAddr(address)}, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) && !(errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && time.Since(started) < 500*time.Millisecond) {
			return nil, fmt.Errorf("connect test pipe: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}
