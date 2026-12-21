package guard

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/bootid"
	"sentinel-inspect/agent/internal/config"
	"sentinel-inspect/agent/internal/exitauth"
	"sentinel-inspect/agent/internal/ipc"
	"sentinel-inspect/agent/internal/procutil"
	"sentinel-inspect/agent/internal/protection"
)

type Supervisor struct {
	Config             config.Config
	ConfigPath         string
	KeyPath            string
	AgentBinary        string
	Secret             []byte
	Audit              *auditlog.Log
	GuardAckPath       string
	GuardSessionPath   string // Guard-only HMAC-sealed manager generation
	RootCAs            *x509.CertPool
	AgentUID           uint32 // dedicated Linux child identity; never root in production
	AgentGID           uint32
	AgentRestrictedSID string // dedicated Windows restricting SID
	// Set by the local service monitor only after a trusted OS shutdown
	// notification. The child and its IPC messages cannot set this latch.
	HostShutdownObserved  func() bool
	PulseStaleTimeout     time.Duration // default 15s: hung/suspended agent forced restart
	OfflineRestartTimeout time.Duration // default 60s: prolonged disconnect triggers host process restart
	ApprovedExitGrace     time.Duration // default/max 15s: a consumed permit must be followed by child exit
	RestartDelay          time.Duration // default 2s: cooldown before respawning after abnormal exit/restart
	WatchTickInterval     time.Duration // default 1s: supervisor liveness check interval
	hostShutdownOnce      sync.Once     // Monitor and child-exit paths share one signed event
	hostShutdownErr       error
	replayMu              sync.Mutex
	ackMu                 sync.RWMutex  // Guard ACK readers and atomic replacement share one Windows-safe boundary
	replayWake            chan struct{} // coalesced, nonblocking request to flush Guard-only WAL
	heartbeatMu           sync.Mutex
	heartbeatRequestMu    sync.Mutex
	lastHeartbeatAt       int64
	sessionMu             sync.RWMutex
	guardSessionNonce     string
	httpMu                sync.Mutex
	httpClient            *http.Client
	httpTransport         *http.Transport
	httpCertPin           string
	httpRootCAs           *x509.CertPool
	lastSyncedWalSize     int64
	lastSyncedWalModNano  int64
	lastSyncedSeq         uint64
	lastSyncedSig         string
}

const maxHostShutdownBatchEvents = 128
const maxHostShutdownBatchBytes = 512 << 10
const maxHostShutdownBatchRequests = 16
const maxApprovedExitGrace = 15 * time.Second

func (s *Supervisor) approvedExitGrace() time.Duration {
	if s.ApprovedExitGrace > 0 && s.ApprovedExitGrace < maxApprovedExitGrace {
		return s.ApprovedExitGrace
	}
	return maxApprovedExitGrace
}

func (s *Supervisor) pulseStaleTimeout() time.Duration {
	if s.PulseStaleTimeout > 0 {
		return s.PulseStaleTimeout
	}
	return 15 * time.Second
}

func (s *Supervisor) offlineRestartTimeout() time.Duration {
	if s.OfflineRestartTimeout > 0 {
		return s.OfflineRestartTimeout
	}
	return 60 * time.Second
}

func (s *Supervisor) restartDelay() time.Duration {
	if s.RestartDelay > 0 {
		return s.RestartDelay
	}
	return 2 * time.Second
}

func (s *Supervisor) watchTickInterval() time.Duration {
	if s.WatchTickInterval > 0 {
		return s.WatchTickInterval
	}
	return time.Second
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
// Any unauthorized exit, hung/suspended process, or prolonged offline drop
// triggers an immediate signed audit and an automatic host-side restart.
func (s *Supervisor) Run(ctx context.Context) error {
	if s.Config.AgentID == "" || s.ConfigPath == "" || s.KeyPath == "" ||
		s.AgentBinary == "" || s.Audit == nil || len(s.Secret) != 32 ||
		s.GuardSessionPath == "" || s.GuardAckPath == "" {
		return errors.New("incomplete guard configuration")
	}
	if err := s.loadSessionNonce(); err != nil {
		return err
	}
	if _, err := os.Stat(s.AgentBinary); err != nil {
		return err
	}
	address := Address(s.Config.GuardIPC)
	if err := prepareGuardDirectory(address); err != nil {
		return err
	}
	if err := prepareAgentRuntime(s.AgentUID, s.AgentGID); err != nil {
		return err
	}
	backgroundCtx, stopBackground := context.WithCancel(ctx)
	s.replayWake = make(chan struct{}, 1)
	var background sync.WaitGroup
	background.Add(2)
	go func() { defer background.Done(); s.HeartbeatLoop(backgroundCtx) }()
	go func() { defer background.Done(); s.ReplayLoop(backgroundCtx) }()
	defer func() {
		stopBackground()
		background.Wait()
		s.closeHTTPTransport()
	}()
	consecutiveOfflineRestarts := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		cmd := exec.Command(s.AgentBinary, "--config", s.ConfigPath, "--key", s.KeyPath)
		procutil.ConfigureSilent(cmd)
		exited, cleanupJob, err := startSupervisedChild(cmd, s)
		if err != nil {
			if _, statErr := os.Stat(s.AgentBinary); statErr != nil {
				return err
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(s.restartDelay()):
				continue
			}
		}
		offlineThreshold := s.offlineRestartTimeout()
		if offlineThreshold > 0 && consecutiveOfflineRestarts > 0 {
			shift := consecutiveOfflineRestarts
			if shift > 2 {
				shift = 2
			}
			offlineThreshold = offlineThreshold << shift
			if offlineThreshold > 5*time.Minute {
				offlineThreshold = 5 * time.Minute
			}
		}
		accepted, reason, childExited, connectedOnce, err := s.watchChild(ctx, address, cmd.Process.Pid, exited, offlineThreshold)
		if connectedOnce {
			consecutiveOfflineRestarts = 0
		}
		if err != nil {
			if !childExited {
				_ = cmd.Process.Kill()
				<-exited
			}
			cleanupJob()
			return err
		}
		if !childExited {
			_ = cmd.Process.Kill()
			<-exited
		}
		cleanupJob()
		if accepted {
			return ErrAuthorizedExit
		}
		// Never turn an operating-system shutdown into a kill allegation. The
		// guard checks OS state itself rather than trusting an agent IPC claim.
		if s.hostShuttingDown(reason) {
			if err := s.RecordHostShutdown(reason); err != nil {
				return err
			}
			return ErrHostShutdown
		}
		if reason == "offline_watchdog_restart" {
			consecutiveOfflineRestarts++
		} else {
			consecutiveOfflineRestarts = 0
		}
		event, err := s.recordUnexpectedChildExit(reason, cmd.Process.Pid)
		if err != nil {
			return err
		}
		// A failed report remains in the separate Guard WAL and the Guard-only
		// replay loop will retry from its last authenticated manager cursor.
		_ = s.Report(ctx, event)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.restartDelay()):
		}
	}
}

// recordUnexpectedChildExit records an independent Guard observation. A late
// replay of this WAL may mark the manager's *current* Agent session offline
// only when its kernel boot ID and Guard-only manager generation still match.
// If either proof is unavailable, retain the signed critical evidence without
// inventing it from the Agent-owned enrollment configuration.
func (s *Supervisor) recordUnexpectedChildExit(reason string, pid int) (auditlog.Event, error) {
	bootID, err := bootid.Current()
	if err != nil {
		bootID = ""
	}
	detail := map[string]any{
		"signalOrAction": reason,
		"pid":            pid,
		"source":         "guard",
		"bootId":         bootID,
	}
	if nonce := s.currentSessionNonce(); nonce != "" && guardSessionNoncePattern.MatchString(nonce) {
		detail["guardSessionNonce"] = nonce
	}
	eventType := "guard_detected_kill"
	switch reason {
	case "offline_watchdog_restart":
		eventType = "abnormal_offline"
		detail["offlineReason"] = "客户端持续掉线超时，守护进程已在主机自动重启客户端"
	case "agent_unresponsive_restart":
		detail["offlineReason"] = "客户端进程无响应或疑似被挂起，守护进程已自动强制重启"
	default:
		killer := detectKiller(pid, reason)
		detail["offlineReason"] = killer.Reason
		if killer.App != "" {
			detail["killerApp"] = killer.App
		}
		if killer.Pid > 0 {
			detail["killerPid"] = killer.Pid
		}
	}
	return s.Audit.Append(eventType, detail, time.Now())
}

func (s *Supervisor) hostShuttingDown(reason string) bool {
	return confirmedHostShutdown(reason, s.HostShutdownObserved, protection.IsHostShuttingDown, func() bool {
		return protection.WaitForHostShutdown(context.Background(), s.HostShutdownObserved, 900*time.Millisecond)
	})
}

func confirmedHostShutdown(reason string, observed func() bool, quickProbe func() bool, awaitProbe func() bool) bool {
	if observed != nil && observed() {
		return true
	}
	if quickProbe() {
		return true
	}
	// systemd can stop the child before logind's DBus notification reaches
	// this process. Bound the race window for a normal SIGTERM/clean exit,
	// without delaying the SIGKILL or nonzero-exit forensic path.
	if reason == "signal_terminated" || reason == "exit_code_0_without_permit" {
		return awaitProbe()
	}
	return false
}

// RecordHostShutdown refreshes the manager generation when reachable, then
// persists exactly one signed WAL event and makes one bounded report. If the
// network is down, the cached generation (or no generation) is still audited;
// the manager only grants grace for its current verified generation.
func (s *Supervisor) RecordHostShutdown(reason string) error {
	s.hostShutdownOnce.Do(func() {
		if s.Audit == nil {
			s.hostShutdownErr = errors.New("missing guard audit WAL")
			return
		}
		bootID, bootErr := bootid.Current()
		if bootErr != nil {
			// Preserve the shutdown in the local signed WAL, but the manager must
			// treat it as unverified rather than trusting an enrollment fallback.
			bootID = ""
		}
		if s.GuardSessionPath != "" {
			refreshCtx, stop := context.WithTimeout(context.Background(), 800*time.Millisecond)
			_ = s.SendHeartbeat(refreshCtx)
			stop()
		}
		detail := map[string]any{"source": "guard", "signalOrAction": reason, "bootId": bootID}
		if nonce := s.currentSessionNonce(); nonce != "" {
			detail["guardSessionNonce"] = nonce
		}
		event, err := s.Audit.Append("host_shutdown", detail, time.Now())
		if err != nil {
			s.hostShutdownErr = err
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = s.reportHostShutdownBatch(ctx, event)
	})
	return s.hostShutdownErr
}

// The agent can append a signed event just before the guard observes logind.
// Send verified contiguous WAL batches from the beginning through this exact
// host_shutdown. The manager treats an already-durable prefix as a no-op and
// only grants shutdown grace when a newly accepted final Guard event is the
// host shutdown; neither this client nor the manager may skip a predecessor.
func (s *Supervisor) reportHostShutdownBatch(ctx context.Context, host auditlog.Event) error {
	if host.EventType != "host_shutdown" || host.Sequence == 0 || s.Audit == nil {
		return errors.New("invalid host shutdown audit tail")
	}
	if s.GuardAckPath != "" {
		if err := s.ReplayGuardWAL(ctx); err != nil {
			return err
		}
		verified, err := s.Audit.Snapshot()
		if err != nil {
			return err
		}
		defer verified.Close()
		ack, err := s.readAck(verified)
		if err != nil {
			return err
		}
		if ack.Sequence < host.Sequence {
			return errors.New("host shutdown remains in the Guard WAL replay queue")
		}
		return nil
	}
	snapshot, err := s.Audit.Snapshot()
	if err != nil {
		return err
	}
	defer snapshot.Close()
	if host.Sequence > uint64(snapshot.Count()) {
		return errors.New("host shutdown is missing from signed WAL")
	}
	type signedReport struct {
		auditlog.Event
		AgentID         string `json:"agentId"`
		GuardKeyVersion int    `json:"guardKeyVersion"`
		WalSequence     uint64 `json:"walSequence"`
		WalPrevious     string `json:"walPrevious"`
	}
	after := 0
	for requestCount := 0; after < int(host.Sequence); requestCount++ {
		if requestCount >= maxHostShutdownBatchRequests {
			return errors.New("host shutdown needs more than 16 bounded WAL requests")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		limit := min(maxHostShutdownBatchEvents, int(host.Sequence)-after)
		events, err := snapshot.Batch(after, limit, 480<<10)
		if err != nil {
			return err
		}
		if len(events) == 0 || events[0].Sequence != uint64(after+1) {
			return errors.New("host shutdown WAL batch is empty or non-contiguous")
		}
		reports := make([]signedReport, 0, len(events))
		for _, event := range events {
			reports = append(reports, signedReport{Event: event, AgentID: s.Config.AgentID, GuardKeyVersion: 2, WalSequence: event.Sequence, WalPrevious: event.Previous})
		}
		if reports[len(reports)-1].WalSequence == host.Sequence && reports[len(reports)-1].Signature != host.Signature {
			return errors.New("host shutdown WAL tail changed before reporting")
		}
		body, err := json.Marshal(struct {
			AgentID string         `json:"agentId"`
			Events  []signedReport `json:"events"`
		}{AgentID: s.Config.AgentID, Events: reports})
		if err != nil {
			return err
		}
		if len(body) > maxHostShutdownBatchBytes {
			return errors.New("host shutdown report exceeds 512 KiB limit")
		}
		if err := s.postReport(ctx, body); err != nil {
			return err
		}
		after += len(events)
	}
	return nil
}

// watch accepts only peers whose kernel-reported process ID equals the child
// it launched. A one-time authenticated permit must arrive before child exit.
func (s *Supervisor) watch(ctx context.Context, address string, pid int, exited <-chan error) (bool, string, error) {
	accepted, reason, _, _, err := s.watchChild(ctx, address, pid, exited, s.offlineRestartTimeout())
	return accepted, reason, err
}

func (s *Supervisor) watchChild(
	ctx context.Context,
	address string,
	pid int,
	exited <-chan error,
	offlineThreshold time.Duration,
) (bool, string, bool, bool, error) {
	if err := prepareGuardDirectory(address); err != nil {
		return false, "", false, false, err
	}
	if err := ipc.ReclaimStaleSocket(address, s.AgentUID); err != nil {
		return false, "", false, false, err
	}
	listener, err := ipc.Listen(address, s.AgentUID)
	if err != nil {
		return false, "", false, false, err
	}
	defer func() {
		_ = listener.Close()
	}()
	bootID, err := bootid.Current()
	if err != nil {
		return false, "", false, false, err
	}
	verifier, err := exitauth.NewPermitVerifier(s.Config.AgentID, s.Secret, s.Audit, bootID)
	if err != nil {
		return false, "", false, false, err
	}
	defer verifier.Close()
	offline, err := exitauth.NewOfflineVerifier(s.Config.AgentID, s.Secret, s.Audit, bootID)
	if err != nil {
		return false, "", false, false, err
	}
	defer offline.Close()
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
	ticker := time.NewTicker(s.watchTickInterval())
	defer ticker.Stop()
	lastPulse := time.Now()
	// A child may need several seconds to initialize after an OS boot. The
	// pre-first-pulse watchdog still enforces pulseStale, but boot latency is
	// not evidence that an established heartbeat was interrupted.
	pulseSeen := false
	pulseStale := s.pulseStaleTimeout()
	pulseWarnThreshold := 3 * time.Second
	if pulseStale < pulseWarnThreshold {
		pulseWarnThreshold = pulseStale / 2
	}
	pulseWarnLogged := false
	everReportedConn := false
	connected := false
	connectedOnce := false
	disconnectedSince := time.Now()
	accepted := false
	var approvedExitDeadline time.Time
	var acceptedPermit exitauth.ExitPermit
	acceptedGuardSessionNonce := ""
	expireApprovedExit := func(now time.Time) error {
		if !accepted || now.Before(approvedExitDeadline) {
			return nil
		}
		// The signed permit was valid when consumed, but it cannot suspend the
		// independent watchdog forever if the less-privileged child keeps running.
		detail := map[string]any{
			"source": "guard", "signalOrAction": "permit_exit_deadline_exceeded", "bootId": bootID,
			"authId": acceptedPermit.AuthID, "permitNonce": acceptedPermit.Nonce,
		}
		if acceptedGuardSessionNonce != "" {
			hash := sha256.Sum256([]byte(acceptedGuardSessionNonce))
			detail["guardSessionHash"] = hex.EncodeToString(hash[:])
		}
		if _, err := s.Audit.Append("tamper_detected", detail, now); err != nil {
			return err
		}
		// The child may still be alive and pulsing. Wake the independent HTTP
		// replay worker now; never block the watchdog on manager I/O.
		s.requestReplay()
		accepted = false
		approvedExitDeadline = time.Time{}
		acceptedPermit = exitauth.ExitPermit{}
		acceptedGuardSessionNonce = ""
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return false, "", false, connectedOnce, ctx.Err()
		case err := <-exited:
			if expiryErr := expireApprovedExit(time.Now()); expiryErr != nil {
				return false, "", true, connectedOnce, expiryErr
			}
			return accepted, describeExit(err), true, connectedOnce, nil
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
			response := map[string]any{}
			if e == nil {
				switch action {
				case "pulse":
					if len(raw) == 1 {
						lastPulse = time.Now()
						pulseSeen = true
						pulseWarnLogged = false
					} else if len(raw) == 2 {
						connRaw, ok := raw["connected"]
						var isConnected bool
						if !ok {
							e = errors.New("unexpected pulse fields")
						} else if err := json.Unmarshal(connRaw, &isConnected); err != nil {
							e = errors.New("invalid pulse connected flag")
						} else {
							lastPulse = time.Now()
							pulseSeen = true
							pulseWarnLogged = false
							everReportedConn = true
							if isConnected {
								connected = true
								connectedOnce = true
								disconnectedSince = time.Time{}
							} else {
								if connected || disconnectedSince.IsZero() {
									disconnectedSince = time.Now()
								}
								connected = false
							}
						}
					} else {
						e = errors.New("unexpected pulse fields")
					}
				case "permit":
					if len(raw) != 2 {
						e = errors.New("unexpected permit fields")
					} else {
						// Extend the IPC deadline before synchronous manager heartbeat/WAL replay.
						_ = c.SetDeadline(time.Now().Add(8 * time.Second))
						var permit exitauth.ExitPermit
						permitSessionNonce := ""
						e = json.Unmarshal(raw["permit"], &permit)
						if e == nil && s.GuardSessionPath != "" {
							refreshCtx, stop := context.WithTimeout(ctx, 3*time.Second)
							e = s.SendHeartbeat(refreshCtx)
							stop()
							if e == nil && s.currentSessionNonce() == "" {
								e = errors.New("Guard manager session unavailable")
							}
						}
						if e == nil {
							permitSessionNonce = s.currentSessionNonce()
							e = verifier.Consume(permit, time.Now(), permitSessionNonce)
						}
						if e == nil {
							accepted = true
							acceptedPermit = permit
							acceptedGuardSessionNonce = permitSessionNonce
							approvedExitDeadline = time.Now().Add(s.approvedExitGrace())
							if s.GuardAckPath != "" {
								reportCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
								_ = s.ReplayGuardWAL(reportCtx)
								cancel()
							}
						}
					}
				case "offline_challenge":
					if len(raw) != 1 || !everReportedConn || connected {
						e = errors.New("offline challenge requires a disconnected manager")
					} else {
						var challenge string
						challenge, e = offline.Challenge()
						if e == nil {
							response["challenge"] = challenge
						}
					}
				case "offline_exit":
					if len(raw) != 3 || !everReportedConn || connected {
						e = errors.New("offline response requires a disconnected manager")
					} else {
						var challenge, code string
						if err := json.Unmarshal(raw["challenge"], &challenge); err != nil || !exitauth.VerifyChallengeFormat(challenge) {
							e = errors.New("invalid offline challenge")
						} else if err := json.Unmarshal(raw["code"], &code); err != nil || exitauth.ParseCode(code) != nil {
							e = errors.New("invalid offline response")
						} else {
							var permit exitauth.ExitPermit
							nonce := s.currentSessionNonce()
							permit, e = offline.VerifyOffline(challenge, code, time.Now(), nonce)
							if e == nil {
								e = verifier.Consume(permit, time.Now(), nonce)
							}
							if e == nil {
								accepted = true
								acceptedPermit = permit
								acceptedGuardSessionNonce = nonce
								approvedExitDeadline = time.Now().Add(s.approvedExitGrace())
							}
							response["attemptsRemaining"] = offline.RemainingAttempts()
							response["attemptsKnown"] = true
						}
					}
				default:
					e = errors.New("unknown guard action")
				}
			}
			result := response
			result["ok"] = e == nil
			if e != nil {
				result["error"] = e.Error()
			}
			_ = json.NewEncoder(c).Encode(result)
			_ = c.Close()
		case <-ticker.C:
			if err := expireApprovedExit(time.Now()); err != nil {
				return false, "", false, connectedOnce, err
			}
			if accepted {
				continue
			}
			if time.Since(lastPulse) > pulseStale {
				return false, "agent_unresponsive_restart", false, connectedOnce, nil
			}
			if pulseSeen && !pulseWarnLogged && pulseWarnThreshold > 0 && time.Since(lastPulse) > pulseWarnThreshold {
				pulseWarnLogged = true
				_, _ = s.Audit.Append("tamper_detected", map[string]any{"source": "guard", "signalOrAction": "heartbeat_stale"}, time.Now())
			}
			if everReportedConn && !connected && !disconnectedSince.IsZero() && offlineThreshold > 0 && time.Since(disconnectedSince) >= offlineThreshold {
				return false, "offline_watchdog_restart", false, connectedOnce, nil
			}
		case err := <-listenerError:
			return false, "", false, connectedOnce, fmt.Errorf("guard IPC listener stopped: %w", err)
		}
	}
}

// Report transmits a signed guard audit event immediately over pinned HTTPS.
func (s *Supervisor) Report(ctx context.Context, event auditlog.Event) error {
	if s.GuardAckPath != "" {
		return s.ReplayGuardWAL(ctx)
	}
	return s.report(ctx, event)
}

func (s *Supervisor) report(ctx context.Context, event auditlog.Event) error {
	if event.Sequence == 0 || (event.Sequence == 1 && event.Previous != "") || (event.Sequence > 1 && len(event.Previous) != 64) {
		return errors.New("missing signed WAL chain metadata")
	}
	// One enrollment token may register multiple agents. Include the exact
	// device identity with the signed event so the guard-only HTTP fallback
	// cannot be misattributed when its WebSocket session is unavailable.
	body, err := json.Marshal(struct {
		AgentID         string `json:"agentId"`
		GuardKeyVersion int    `json:"guardKeyVersion"`
		WalSequence     uint64 `json:"walSequence"`
		WalPrevious     string `json:"walPrevious"`
		auditlog.Event
	}{AgentID: s.Config.AgentID, GuardKeyVersion: 2, WalSequence: event.Sequence, WalPrevious: event.Previous, Event: event})
	if err != nil {
		return err
	}
	return s.postReport(ctx, body)
}

func (s *Supervisor) postReport(ctx context.Context, body []byte) error {
	response, err := s.postGuardJSON(ctx, "/api/agents/v1/abnormal-exit", body)
	if err != nil {
		return err
	}
	_ = response
	return nil
}

// HeartbeatLoop is Guard-originated proof of process liveness. The Agent
// cannot create its random nonce or signature with the deviceSecret alone.
// Keep these ephemeral proofs out of guard.wal to avoid unbounded disk growth.
func (s *Supervisor) HeartbeatLoop(ctx context.Context) {
	if s.Config.AgentID == "" || len(s.Secret) != 32 {
		return
	}
	if err := s.SendHeartbeat(ctx); err != nil {
		// On fresh startup, Guard's first heartbeat can race ahead of Agent's initial
		// WS hello (before Manager records lastBootId). Retry once promptly at 2s.
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			_ = s.SendHeartbeat(attempt)
			cancel()
		}
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			_ = s.SendHeartbeat(attempt)
			cancel()
		}
	}
}

func (s *Supervisor) SendHeartbeat(ctx context.Context) error {
	s.heartbeatRequestMu.Lock()
	defer s.heartbeatRequestMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(s.Secret) != 32 || s.Config.AgentID == "" {
		return errors.New("missing Guard heartbeat identity")
	}
	bootID, err := bootid.Current()
	if err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	s.heartbeatMu.Lock()
	occurredAt := time.Now().UnixMilli()
	if occurredAt <= s.lastHeartbeatAt {
		occurredAt = s.lastHeartbeatAt + 1
	}
	s.lastHeartbeatAt = occurredAt
	s.heartbeatMu.Unlock()
	nonceHex := hex.EncodeToString(nonce[:])
	mac := hmac.New(sha256.New, s.Secret)
	_, _ = fmt.Fprintf(mac, "GUARD_HEARTBEAT_V2|%s|%s|%s|%d", s.Config.AgentID, bootID, nonceHex, occurredAt)
	body, err := json.Marshal(struct {
		AgentID    string `json:"agentId"`
		BootID     string `json:"bootId"`
		Nonce      string `json:"nonce"`
		OccurredAt int64  `json:"occurredAt"`
		Signature  string `json:"signature"`
	}{s.Config.AgentID, bootID, nonceHex, occurredAt, hex.EncodeToString(mac.Sum(nil))})
	if err != nil {
		return err
	}
	response, err := s.postGuardJSON(ctx, "/api/agents/v1/guard-heartbeat", body)
	if err != nil {
		return err
	}
	var ack struct {
		OK                bool   `json:"ok"`
		GuardSessionNonce string `json:"guardSessionNonce"`
	}
	if err := json.Unmarshal(response, &ack); err != nil || !ack.OK || !guardSessionNoncePattern.MatchString(ack.GuardSessionNonce) {
		return errors.New("Guard heartbeat not acknowledged")
	}
	return s.persistSessionNonce(ack.GuardSessionNonce)
}

func (s *Supervisor) guardHTTPClient() *http.Client {
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	if s.httpClient != nil && s.httpCertPin == s.Config.CertPin && s.httpRootCAs == s.RootCAs {
		return s.httpClient
	}
	if s.httpTransport != nil {
		s.httpTransport.CloseIdleConnections()
	}
	pin := s.Config.CertPin
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.RootCAs,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return errors.New("missing TLS peer certificate")
			}
			sum := sha256.Sum256(state.PeerCertificates[0].Raw)
			if fmt.Sprintf("%x", sum) != pin {
				return errors.New("manager certificate pin mismatch")
			}
			return nil
		},
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsConfig,
		MaxIdleConns:        4,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     60 * time.Second,
	}
	s.httpTransport = tr
	s.httpClient = &http.Client{Transport: tr}
	s.httpCertPin = pin
	s.httpRootCAs = s.RootCAs
	return s.httpClient
}

func (s *Supervisor) closeHTTPTransport() {
	s.httpMu.Lock()
	tr := s.httpTransport
	s.httpTransport = nil
	s.httpClient = nil
	s.httpMu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

func (s *Supervisor) postGuardJSON(ctx context.Context, route string, body []byte) ([]byte, error) {
	target, err := url.Parse(s.Config.ManagerURL)
	if err != nil || target.Scheme != "wss" || target.Host == "" {
		return nil, errors.New("invalid manager URL")
	}
	target.Scheme = "https"
	target.Path = route
	target.RawQuery = ""
	reqCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		reqCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if len(s.Secret) != 32 {
		return nil, errors.New("missing Guard-only report secret")
	}
	bearerMAC := hmac.New(sha256.New, s.Secret)
	_, _ = bearerMAC.Write([]byte("GUARD_HTTP_BEARER_V2"))
	bearer := hex.EncodeToString(bearerMAC.Sum(nil))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	res, err := s.guardHTTPClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("Guard request rejected: HTTP %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, 8192))
}
