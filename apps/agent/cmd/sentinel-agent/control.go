package main

import (
	"context"
	"errors"
	"net"
	"os"
	"time"

	"github.com/google/uuid"
	"sentinel-inspect/agent/internal/exitauth"
	"sentinel-inspect/agent/internal/guard"
	"sentinel-inspect/agent/internal/ipc"
	"sentinel-inspect/agent/internal/protocol"
)

func (a *agent) firstGuardPulse(ctx context.Context) error {
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for {
		attempt, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		err := guard.Pulse(attempt, a.cfg.GuardIPC)
		cancel()
		if err == nil {
			a.guardAlive.Store(true)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("guard heartbeat unavailable")
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func (a *agent) pulseGuard(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	consecutiveFailures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			connected := a.client != nil && a.client.Connected()
			attempt, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
			err := guard.PulseWithStatus(attempt, a.cfg.GuardIPC, connected)
			cancel()
			if err == nil {
				consecutiveFailures = 0
				a.guardAlive.Store(true)
				continue
			}
			a.guardAlive.Store(false)
			consecutiveFailures++
			if consecutiveFailures >= 5 && !a.authorized.Load() {
				if a.log != nil {
					_, _ = a.log.Append("tamper_detected", map[string]any{
						"source":         "agent",
						"signalOrAction": "guard_process_lost",
						"offlineReason":  "守护进程失联，客户端自动退出以触发重启恢复",
					}, time.Now())
				}
				a.guardLost.Store(true)
				if a.cancel != nil {
					a.cancel()
				}
				return
			}
		}
	}
}
func (a *agent) serveControl(ctx context.Context, listener net.Listener) {
	go func() { <-ctx.Done(); _ = listener.Close() }()
	// Bound concurrent local IPC handlers so a local unprivileged process cannot
	// exhaust goroutines or file descriptors on the agent control pipe/socket.
	sem := make(chan struct{}, 8)
	consecutiveErrs := 0
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			consecutiveErrs++
			if consecutiveErrs >= 20 {
				a.cancel()
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		consecutiveErrs = 0
		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-sem }()
				a.serveControlConn(c)
			}(conn)
		default:
			_ = ipc.WriteResponse(conn, ipc.Response{Error: "local control channel busy"})
			_ = conn.Close()
		}
	}
}
func (a *agent) serveControlConn(conn net.Conn) {
	defer conn.Close()
	request, err := ipc.ReadRequest(conn)
	if err != nil {
		_ = ipc.WriteResponse(conn, ipc.Response{Error: "invalid local request"})
		return
	}
	result := a.handleLocal(request)
	_ = ipc.WriteResponse(conn, result)
	if result.OK && a.authorized.Load() && a.cancel != nil {
		// Flush the authorized-exit acknowledgement to sentinel-ctl / sentinel-tray
		// before cancelling the agent context so the local caller never sees a premature EOF.
		_ = conn.Close()
		a.cancel()
	}
}
func (a *agent) handleLocal(request ipc.Request) ipc.Response {
	if err := request.Validate(); err != nil {
		return ipc.Response{Error: "invalid local request"}
	}
	connected := a.client != nil && a.client.Connected()
	if request.Action == "status" {
		host, _ := os.Hostname()
		a.mu.Lock()
		grantActive := a.grantID != "" && a.grantUntil > time.Now().UnixMilli()
		a.mu.Unlock()
		state := "protected"
		if a.authorized.Load() {
			state = "exit_authorized"
		}
		return ipc.Response{
			OK:              true,
			AgentID:         a.cfg.AgentID,
			Hostname:        host,
			Version:         a.cfg.Version,
			Connected:       connected,
			GuardAlive:      a.guardAlive.Load(),
			ProtectionState: state,
			GrantActive:     grantActive,
		}
	}
	if !a.guardAlive.Load() {
		return ipc.Response{Error: "guard unavailable"}
	}
	switch request.Action {
	case "challenge":
		if connected {
			return ipc.Response{Error: "offline challenge requires a disconnected manager"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		code, err := guard.OfflineChallenge(ctx, a.cfg.GuardIPC)
		if err != nil {
			return ipc.Response{Error: boundError(err)}
		}
		return ipc.Response{OK: true, AgentID: a.cfg.AgentID, Challenge: code}
	case "exit":
		if request.Mode == "offline_challenge" {
			if connected {
				return ipc.Response{Error: "offline response requires a disconnected manager"}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			remaining, known, err := guard.VerifyOffline(ctx, a.cfg.GuardIPC, request.Challenge, request.Code)
			if err != nil {
				return ipc.Response{Error: boundError(err), AttemptsRemaining: remaining, AttemptsKnown: known}
			}
			a.authorized.Store(true)
			return ipc.Response{OK: true, AgentID: a.cfg.AgentID}
		}
		if !connected {
			return ipc.Response{Error: "manager is offline; request an offline challenge"}
		}
		reqID := uuid.NewString()
		waiter := make(chan ipc.Response, 1)
		a.mu.Lock()
		authID, until := a.grantID, a.grantUntil
		if authID == "" || until <= time.Now().UnixMilli() {
			a.mu.Unlock()
			return ipc.Response{Error: "no current administrator approval"}
		}
		a.pending[reqID] = pendingExit{authID: authID, reply: waiter}
		a.mu.Unlock()
		defer func() { a.mu.Lock(); delete(a.pending, reqID); a.mu.Unlock() }()
		wait, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := a.client.Submit(wait, protocol.ExitVerify{T: "exit_verify", ReqID: reqID, AuthID: authID, Code: request.Code, Mode: "online"})
		if err != nil {
			return ipc.Response{Error: "manager connection unavailable"}
		}
		select {
		case reply := <-waiter:
			return reply
		case <-wait.Done():
			return ipc.Response{Error: "exit verification timed out"}
		}
	default:
		return ipc.Response{Error: "unsupported local action"}
	}
}
func (a *agent) acceptPermit(ctx context.Context, permit exitauth.ExitPermit) error {
	if err := exitauth.ValidatePermitShape(permit, a.cfg.AgentID, time.Now()); err != nil {
		return err
	}
	if err := guard.SendPermit(ctx, a.cfg.GuardIPC, permit); err != nil {
		return err
	}
	a.authorized.Store(true)
	if a.cancel != nil {
		// Safety fallback if acceptPermit was invoked outside serveControlConn;
		// normal local IPC callers trigger a.cancel() immediately after flushing the reply.
		time.AfterFunc(250*time.Millisecond, func() {
			a.cancel()
		})
	}
	return nil
}
func (a *agent) deliver(id string, response ipc.Response) {
	a.mu.Lock()
	entry := a.pending[id]
	delete(a.pending, id)
	a.mu.Unlock()
	if entry.reply != nil {
		select {
		case entry.reply <- response:
		default:
		}
	}
}
