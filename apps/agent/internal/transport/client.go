// Package transport keeps one bounded, pinned WSS connection to the manager.
package transport

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"sentinel-inspect/agent/internal/protocol"
)

var pinPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var ErrDisconnected = errors.New("manager WSS session is not connected")

// Outbound must be sent on an unbuffered channel. Receipt must be buffered by
// one; the producer waits for the result before treating an online code as
// delivered. A disconnected session does not consume the channel.
type Outbound struct {
	Frame   any
	Receipt chan<- error
}
type sessionWriter func(context.Context, any) error

// Client never constructs a command or writes host files. Handle receives only
// validated manager frames and returns typed upstream frames for transmission.
type Client struct {
	URL                  string
	Token                string
	CertPin              string         // lower-case SHA-256 of the leaf certificate's raw DER bytes
	ExpectedDeviceSecret []byte         // optional trusted-enrollment key; welcome may confirm it, never rotate it
	RootCAs              *x509.CertPool // optional private trust roots, primarily for tests
	Hello                func() (protocol.Hello, error)
	Handle               func(context.Context, any) ([]any, error)
	HeartbeatInterval    time.Duration // zero means 10 seconds
	GuardAlive           func() bool   // when set, a failed local guard pulse fails the session closed
	OnError              func(error)
	Outgoing             <-chan Outbound
	activeMu             sync.RWMutex
	active               sessionWriter
}

func (c *Client) Connected() bool {
	c.activeMu.RLock()
	defer c.activeMu.RUnlock()
	return c.active != nil
}

// Submit synchronously reports whether a frame was written to the bound WSS
// session. A disconnected client rejects it without consuming or queueing a
// sensitive code; callers retain responsibility for retry/expiry policy.
func (c *Client) Submit(ctx context.Context, frame any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.activeMu.RLock()
	writer := c.active
	c.activeMu.RUnlock()
	if writer == nil {
		return ErrDisconnected
	}
	return writer(ctx, frame)
}

func (c *Client) Validate() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "wss" || u.Host == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return errors.New("manager URL must be wss without userinfo, query or fragment")
	}
	if u.Path != "/ws/agent" {
		return errors.New("manager path must be /ws/agent")
	}
	if c.Token == "" || len(c.Token) > 4096 {
		return errors.New("missing or oversized enrollment token")
	}
	if !pinPattern.MatchString(c.CertPin) {
		return errors.New("invalid TLS certificate pin")
	}
	if c.ExpectedDeviceSecret != nil && len(c.ExpectedDeviceSecret) != 32 {
		return errors.New("invalid expected device secret")
	}
	if c.Hello == nil {
		return errors.New("missing hello source")
	}
	return nil
}

func (c *Client) interval() time.Duration {
	if c.HeartbeatInterval > 0 {
		return c.HeartbeatInterval
	}
	return 10 * time.Second
}
func (c *Client) report(err error) {
	if err != nil && c.OnError != nil {
		c.OnError(err)
	}
}

// Run reconnects after every failed session until the caller cancels it. The
// delay grows from 1 to 60 seconds and includes jitter to avoid synchronized
// reconnect storms across many hosts.
func (c *Client) Run(ctx context.Context) error {
	if err := c.Validate(); err != nil {
		return err
	}
	delay := time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		err := c.RunOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		c.report(err)
		pause := delay + time.Duration(rand.Int63n(int64(delay/4)+1))
		timer := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if delay < 60*time.Second {
			delay *= 2
			if delay > 60*time.Second {
				delay = 60 * time.Second
			}
		}
	}
}

// RunOnce performs one complete session. It validates the default TLS chain
// AND the pinned leaf certificate, so pinning cannot silently disable PKI.
func (c *Client) RunOnce(ctx context.Context) error {
	if err := c.Validate(); err != nil {
		return err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: c.RootCAs, VerifyConnection: func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("TLS peer certificate missing")
		}
		h := sha256.Sum256(state.PeerCertificates[0].Raw)
		if hex.EncodeToString(h[:]) != c.CertPin {
			return errors.New("TLS certificate pin mismatch")
		}
		return nil
	}}
	dialer := websocket.Dialer{HandshakeTimeout: 10 * time.Second, TLSClientConfig: tlsConfig, Proxy: nil, EnableCompression: false}
	conn, res, err := dialer.DialContext(ctx, c.URL, http.Header{"Authorization": {"Bearer " + c.Token}})
	if err != nil {
		if res != nil {
			_ = res.Body.Close()
		}
		return fmt.Errorf("agent WSS dial: %w", err)
	}
	defer conn.Close()
	conn.SetReadLimit(protocol.MaxFrameBytes)
	sessionCtx, stopSession := context.WithCancel(ctx)
	defer stopSession()
	go func() {
		<-sessionCtx.Done()
		_ = conn.Close()
	}()
	var writeMu sync.Mutex
	write := func(writeCtx context.Context, frame any) error {
		b, err := protocol.EncodeUp(frame)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		if err := writeCtx.Err(); err != nil {
			return err
		}
		deadline := time.Now().Add(10 * time.Second)
		if d, ok := writeCtx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		if err := conn.SetWriteDeadline(deadline); err != nil {
			return err
		}
		return conn.WriteMessage(websocket.TextMessage, b)
	}
	hello, err := c.Hello()
	if err != nil {
		return err
	}
	if err := write(sessionCtx, hello); err != nil {
		return err
	}
	// The first manager frame must bind the session to this identity. No task is
	// processed before welcome, including after reconnection.
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	mt, data, err := conn.ReadMessage()
	if err != nil {
		return err
	}
	if mt != websocket.TextMessage {
		return errors.New("manager sent non-text welcome")
	}
	frame, err := protocol.DecodeDown(data)
	if err != nil {
		return err
	}
	welcome, ok := frame.(protocol.Welcome)
	if !ok || welcome.AgentID != hello.AgentID {
		return errors.New("manager welcome identity mismatch")
	}
	if welcome.DeviceSecret != "" {
		provided, err := base64.StdEncoding.DecodeString(welcome.DeviceSecret)
		if err != nil || len(c.ExpectedDeviceSecret) != 32 || subtle.ConstantTimeCompare(provided, c.ExpectedDeviceSecret) != 1 {
			return errors.New("manager device secret mismatch; refusing silent key rotation")
		}
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	c.activeMu.Lock()
	c.active = write
	c.activeMu.Unlock()
	defer func() { c.activeMu.Lock(); c.active = nil; c.activeMu.Unlock() }()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(c.interval())
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
				if c.GuardAlive != nil && !c.GuardAlive() {
					c.report(errors.New("local guard heartbeat missing"))
					_ = conn.Close()
					return
				}
				var mem runtime.MemStats
				runtime.ReadMemStats(&mem)
				if err := write(sessionCtx, protocol.HB{T: "hb", GuardAlive: true, CPUPct: 0, MemMB: float64(mem.Alloc) / (1024 * 1024), TS: time.Now().UnixMilli()}); err != nil {
					c.report(err)
					_ = conn.Close()
					return
				}
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case <-sessionCtx.Done():
				return
			case outbound, ok := <-c.Outgoing:
				if !ok {
					return
				}
				err := c.Submit(sessionCtx, outbound.Frame)
				if outbound.Receipt != nil {
					select {
					case outbound.Receipt <- err:
					case <-sessionCtx.Done():
					case <-stop:
					}
				}
				if err != nil {
					c.report(err)
				}
			}
		}
	}()
	defer func() { close(stop); wg.Wait() }()
	for {
		mt, data, err = conn.ReadMessage()
		if err != nil {
			return err
		}
		if mt != websocket.TextMessage {
			return errors.New("manager sent non-text frame")
		}
		frame, err = protocol.DecodeDown(data)
		if err != nil {
			return fmt.Errorf("invalid manager frame: %w", err)
		}
		if c.Handle == nil {
			continue
		}
		outputs, err := c.Handle(sessionCtx, frame)
		if err != nil {
			return err
		}
		for _, out := range outputs {
			if err := write(sessionCtx, out); err != nil {
				return err
			}
		}
	}
}
