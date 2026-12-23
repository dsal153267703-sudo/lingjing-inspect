// Package transport keeps one bounded, pinned WSS connection to the manager.
package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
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
type AuditSnapshot interface {
	Count() int
	Signature() string
	Batch(after, maxEvents, maxBytes int) ([]protocol.PendingAudit, error)
	Close() error
}

// Client never constructs a command or writes host files. Handle receives only
// validated manager frames and returns typed upstream frames for transmission.
type Client struct {
	URL               string
	Token             string
	CertPin           string         // lower-case SHA-256 of the leaf certificate's raw DER bytes
	RootCAs           *x509.CertPool // optional private trust roots, primarily for tests
	Hello             func() (protocol.Hello, error)
	AuditSnapshot     func() (AuditSnapshot, error) // v2 replay source, verified from local WAL
	Handle            func(context.Context, any) ([]any, error)
	HeartbeatInterval time.Duration // zero means 10 seconds
	ReadTimeout       time.Duration // zero means max(3*interval, 30s) when interval>=1s, else 5s
	GuardAlive        func() bool   // when set, a failed local guard pulse fails the session closed
	OnConnected       func(context.Context) // invoked asynchronously after welcome to flush durable job results
	OnError           func(error)
	Outgoing          <-chan Outbound
	activeMu          sync.RWMutex
	active            sessionWriter
	lastConnectedAt   time.Time
	taskSemOnce       sync.Once
	taskSem           chan struct{}
}

func (c *Client) getTaskSem() chan struct{} {
	c.taskSemOnce.Do(func() {
		c.taskSem = make(chan struct{}, 2)
	})
	return c.taskSem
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
func (c *Client) readTimeout() time.Duration {
	if c.ReadTimeout > 0 {
		return c.ReadTimeout
	}
	iv := c.interval()
	if iv < time.Second {
		return 5 * time.Second
	}
	timeout := 3 * iv
	if timeout < 30*time.Second {
		return 30 * time.Second
	}
	return timeout
}
func (c *Client) report(err error) {
	if err != nil && c.OnError != nil {
		c.OnError(err)
	}
}

// Run reconnects after every failed session until the caller cancels it. The
// delay resets to 1 second after any healthy session (so brief network blips or
// manager restarts recover well inside the 30s heartbeat timeout) and grows up
// to 15 seconds with jitter during extended outages or post-reboot warm-up.
func (c *Client) Run(ctx context.Context) error {
	if err := c.Validate(); err != nil {
		return err
	}
	const maxReconnectDelay = 15 * time.Second
	delay := time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		c.activeMu.Lock()
		c.lastConnectedAt = time.Time{}
		c.activeMu.Unlock()
		err := c.RunOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		c.activeMu.RLock()
		connectedAt := c.lastConnectedAt
		c.activeMu.RUnlock()
		if !connectedAt.IsZero() && time.Since(connectedAt) >= c.interval() {
			delay = time.Second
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
		if delay < maxReconnectDelay {
			delay *= 2
			if delay > maxReconnectDelay {
				delay = maxReconnectDelay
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
	if hello.SyncVersion == 2 {
		ack, ok := frame.(protocol.AuditAck)
		if !ok {
			return errors.New("v2 WAL sync requires an acknowledged manager cursor")
		}
		frame, err = c.replayWAL(sessionCtx, conn, write, hello, ack)
		if err != nil {
			return err
		}
	}
	welcome, ok := frame.(protocol.Welcome)
	if !ok || welcome.AgentID != hello.AgentID {
		return errors.New("manager welcome identity mismatch")
	}
	readTimeout := c.readTimeout()
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(readTimeout))
	})
	if err := conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		return err
	}
	c.activeMu.Lock()
	c.active = write
	c.lastConnectedAt = time.Now()
	c.activeMu.Unlock()
	defer func() { c.activeMu.Lock(); c.active = nil; c.activeMu.Unlock() }()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	if c.OnConnected != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.OnConnected(sessionCtx)
		}()
	}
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
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				pingErr := conn.WriteMessage(websocket.PingMessage, nil)
				writeMu.Unlock()
				if pingErr != nil {
					c.report(pingErr)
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
	taskSem := c.getTaskSem()
	defer func() { stopSession(); close(stop); wg.Wait() }()
	for {
		if err := conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
			return err
		}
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
		switch frame.(type) {
		case protocol.SBOMCollect, protocol.ReadOnlyProbe:
			// Run potentially long-running read-only scans off the read loop and
			// decoupled from sessionCtx so a transient WS disconnect NEVER aborts
			// an in-progress scan; the result persists in joboutbox and flushes on reconnect.
			select {
			case taskSem <- struct{}{}:
			case <-sessionCtx.Done():
				return sessionCtx.Err()
			}
			go func(f any) {
				defer func() { <-taskSem }()
				outputs, handleErr := c.Handle(ctx, f)
				if handleErr != nil {
					c.report(handleErr)
					return
				}
				for _, out := range outputs {
					if writeErr := c.Submit(ctx, out); writeErr != nil {
						// Transient disconnect during delivery is non-fatal when backed by
						// durable joboutbox: the exact payload will be flushed on reconnect.
						c.report(writeErr)
						return
					}
				}
			}(frame)
		default:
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
}

// replayWAL treats the manager's durable cursor as an acknowledgement, not a
// request to truncate the local append-only log. Losing an ACK only resends
// immutable events; no unconfirmed event is discarded.
func (c *Client) replayWAL(
	ctx context.Context, conn *websocket.Conn, write sessionWriter,
	hello protocol.Hello, initial protocol.AuditAck,
) (any, error) {
	if hello.WalTip == nil || c.AuditSnapshot == nil {
		return nil, errors.New("v2 WAL source unavailable")
	}
	snapshot, err := c.AuditSnapshot()
	if err != nil {
		return nil, err
	}
	defer snapshot.Close()
	tip := *hello.WalTip
	if snapshot.Count() < tip.Sequence || tip.Sequence < 1 {
		return nil, errors.New("local WAL changed after v2 hello")
	}
	last, err := snapshot.Batch(tip.Sequence-1, 1, protocol.MaxAuditBatchBytes-512)
	if err != nil || len(last) != 1 || last[0].Signature != tip.Signature {
		return nil, errors.New("local WAL tip changed after v2 hello")
	}
	anchorSignature := ""
	if initial.Sequence > 0 && initial.Sequence <= tip.Sequence {
		anchor, err := snapshot.Batch(initial.Sequence-1, 1, protocol.MaxAuditBatchBytes-512)
		if err != nil || len(anchor) != 1 {
			return nil, errors.New("unable to verify manager WAL cursor")
		}
		anchorSignature = anchor[0].Signature
	}
	if initial.Sequence < 0 || initial.Sequence > tip.Sequence ||
		(initial.Sequence == 0 && initial.Signature != "") ||
		(initial.Sequence > 0 && anchorSignature != initial.Signature) {
		return nil, errors.New("manager WAL cursor does not match local chain")
	}
	read := func() (any, error) {
		if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return nil, err
		}
		mt, data, err := conn.ReadMessage()
		if err != nil {
			return nil, err
		}
		if mt != websocket.TextMessage {
			return nil, errors.New("manager sent non-text WAL sync frame")
		}
		return protocol.DecodeDown(data)
	}
	previous := initial.Signature
	for start := initial.Sequence; start < tip.Sequence; {
		limit := min(protocol.MaxAuditBatchEvents, tip.Sequence-start)
		chunk, err := snapshot.Batch(start, limit, protocol.MaxAuditBatchBytes-512)
		if err != nil {
			return nil, err
		}
		if len(chunk) == 0 {
			return nil, errors.New("single WAL audit exceeds batch budget")
		}
		end := start + len(chunk)
		batch := protocol.AuditBatch{
			T: "audit_batch", StartSequence: start + 1, Previous: previous,
			Events: chunk,
		}
		if err := write(ctx, batch); err != nil {
			return nil, err
		}
		answer, err := read()
		if err != nil {
			return nil, err
		}
		ack, ok := answer.(protocol.AuditAck)
		if !ok || ack.Sequence != end || ack.Signature != chunk[len(chunk)-1].Signature {
			return nil, errors.New("manager WAL ACK mismatches transmitted batch")
		}
		previous = ack.Signature
		start = end
	}
	answer, err := read()
	if err != nil {
		return nil, err
	}
	// An event appended while replay was in progress requires a new handshake
	// with a larger authenticated tip; it is not silently left pending forever.
	latest, err := c.AuditSnapshot()
	if err != nil {
		return nil, err
	}
	defer latest.Close()
	if latest.Count() > tip.Sequence {
		return nil, errors.New("new local WAL events require another sync")
	}
	return answer, nil
}
