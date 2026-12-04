package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/config"
	"sentinel-inspect/agent/internal/exitauth"
	"sentinel-inspect/agent/internal/ipc"
	"sentinel-inspect/agent/internal/protection"
)

type Supervisor struct {
	Config      config.Config
	ConfigPath  string
	KeyPath     string
	AgentBinary string
	Secret      []byte
	Audit       *auditlog.Log
	RootCAs     *x509.CertPool
}

type decodedGuardMessage struct {
	conn   net.Conn
	raw    map[string]json.RawMessage
	action string
	err    error
}

// decodeGuardMessage may wait for an incomplete IPC frame. Keep that wait off
// the child-exit select loop so a SIGKILL is noticed without a read timeout.
func decodeGuardMessage(conn net.Conn, pid int) decodedGuardMessage {
	message := decodedGuardMessage{conn: conn}
	peer, err := ipc.PeerPID(conn)
	if err != nil || peer != pid {
		message.err = errors.New("unexpected peer")
		return message
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	deadline := time.AfterFunc(2*time.Second, func() { _ = conn.Close() })
	defer deadline.Stop()
	decoder := json.NewDecoder(io.LimitReader(conn, 4096))
	decoder.DisallowUnknownFields()
	message.err = decoder.Decode(&message.raw)
	if message.err == nil {
		message.err = json.Unmarshal(message.raw["action"], &message.action)
	}
	return message
}

// ErrAuthorizedExit tells service managers to stop restarting the guard after
// the child has submitted and consumed a valid one-time ExitPermit.
var ErrAuthorizedExit = errors.New("authorized agent exit")
var ErrHostShutdown = errors.New("host shutdown")

const AuthorizedExitCode = 42
const HostShutdownExitCode = 43

// Run supervises a child process. The child relationship gives Linux Wait4
// signal evidence and Windows a waitable process handle without PID polling.
func (s *Supervisor) Run(ctx context.Context) error {
	if s.Config.AgentID == "" || s.ConfigPath == "" || s.KeyPath == "" ||
		s.AgentBinary == "" || s.Audit == nil || len(s.Secret) != 32 {
		return errors.New("incomplete guard configuration")
	}
	if _, err := os.Stat(s.AgentBinary); err != nil {
		return err
	}
	address := Address(s.Config.GuardIPC)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		cmd := exec.Command(s.AgentBinary, "--config", s.ConfigPath, "--key", s.KeyPath)
		if err := cmd.Start(); err != nil {
			return err
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		accepted, reason, err := s.watch(ctx, address, cmd.Process.Pid, exited)
		if err != nil {
			_ = cmd.Process.Kill()
			<-exited
			return err
		}
		if accepted {
			return ErrAuthorizedExit
		}
		// Never turn an operating-system shutdown into a kill allegation. The
		// guard checks OS state itself rather than trusting an agent IPC claim.
		if protection.IsHostShuttingDown() {
			_, err := s.Audit.Append("host_shutdown", map[string]any{"source": "guard", "signalOrAction": reason}, time.Now())
			if err != nil {
				return err
			}
			return ErrHostShutdown
		}
		event, err := s.Audit.Append("guard_detected_kill", map[string]any{
			"signalOrAction": reason, "pid": cmd.Process.Pid, "source": "guard",
		}, time.Now())
		if err != nil {
			return err
		}
		// A failed report stays in the signed local queue and can be sent by
		// the next hello.pendingAudits. The token never enters a URL or log.
		_ = s.report(ctx, event)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

// watch accepts only peers whose kernel-reported process ID equals the child
// it launched. A one-time authenticated permit must arrive before child exit.
func (s *Supervisor) watch(ctx context.Context, address string, pid int, exited <-chan error) (bool, string, error) {
	if err := prepareGuardDirectory(address); err != nil {
		return false, "", err
	}
	if err := ipc.ReclaimStaleSocket(address, uint32(os.Geteuid())); err != nil {
		return false, "", err
	}
	listener, err := ipc.Listen(address, uint32(os.Geteuid()))
	if err != nil {
		return false, "", err
	}
	defer func() {
		_ = listener.Close()
	}()
	verifier, err := exitauth.NewPermitVerifier(s.Config.AgentID, s.Secret, s.Audit)
	if err != nil {
		return false, "", err
	}
	connections := make(chan net.Conn, 8)
	decoded := make(chan decodedGuardMessage, 8)
	parsing := make(chan struct{}, 8)
	listenerError := make(chan error, 1)
	stopAccept := make(chan struct{})
	defer close(stopAccept)
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				select {
				case listenerError <- e:
				default:
				}
				return
			}
			select {
			case connections <- c:
			case <-stopAccept:
				_ = c.Close()
				return
			}
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	lastPulse := time.Now()
	accepted := false
	for {
		select {
		case <-ctx.Done():
			return false, "", ctx.Err()
		case err := <-exited:
			return accepted, describeExit(err), nil
		case c := <-connections:
			select {
			case parsing <- struct{}{}:
				go func() {
					message := decodeGuardMessage(c, pid)
					<-parsing
					select {
					case decoded <- message:
					case <-stopAccept:
						_ = c.Close()
					}
				}()
			default:
				_ = c.Close()
			}
		case message := <-decoded:
			c := message.conn
			raw := message.raw
			action := message.action
			e := message.err
			if e == nil {
				switch action {
				case "pulse":
					if len(raw) != 1 {
						e = errors.New("unexpected pulse fields")
					} else {
						lastPulse = time.Now()
					}
				case "permit":
					if len(raw) != 2 {
						e = errors.New("unexpected permit fields")
					} else {
						var permit exitauth.ExitPermit
						e = json.Unmarshal(raw["permit"], &permit)
						if e == nil {
							e = verifier.Consume(permit, time.Now())
						}
						if e == nil {
							accepted = true
						}
					}
				default:
					e = errors.New("unknown guard action")
				}
			}
			result := map[string]any{"ok": e == nil}
			if e != nil {
				result["error"] = e.Error()
			}
			_ = json.NewEncoder(c).Encode(result)
			_ = c.Close()
		case <-ticker.C:
			if time.Since(lastPulse) > 3*time.Second {
				_, _ = s.Audit.Append("tamper_detected", map[string]any{"source": "guard", "signalOrAction": "heartbeat_stale"}, time.Now())
				lastPulse = time.Now()
			}
		case err := <-listenerError:
			return false, "", fmt.Errorf("guard IPC listener stopped: %w", err)
		}
	}
}

func (s *Supervisor) report(ctx context.Context, event auditlog.Event) error {
	if event.Sequence == 0 || (event.Sequence == 1 && event.Previous != "") || (event.Sequence > 1 && len(event.Previous) != 64) {
		return errors.New("missing signed WAL chain metadata")
	}
	target, err := url.Parse(s.Config.ManagerURL)
	if err != nil || target.Scheme != "wss" || target.Host == "" {
		return errors.New("invalid manager URL")
	}
	target.Scheme = "https"
	target.Path = "/api/agents/v1/abnormal-exit"
	target.RawQuery = ""
	// One enrollment token may register multiple agents. Include the exact
	// device identity with the signed event so the guard-only HTTP fallback
	// cannot be misattributed when its WebSocket session is unavailable.
	body, err := json.Marshal(struct {
		AgentID     string `json:"agentId"`
		WalSequence uint64 `json:"walSequence"`
		WalPrevious string `json:"walPrevious"`
		auditlog.Event
	}{AgentID: s.Config.AgentID, WalSequence: event.Sequence, WalPrevious: event.Previous, Event: event})
	if err != nil {
		return err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.RootCAs,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("missing TLS peer certificate")
			}
			sum := sha256.Sum256(state.PeerCertificates[0].Raw)
			if fmt.Sprintf("%x", sum) != s.Config.CertPin {
				return errors.New("manager certificate pin mismatch")
			}
			return nil
		},
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.Config.Token)
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("audit report rejected: HTTP %d", res.StatusCode)
	}
	return nil
}
