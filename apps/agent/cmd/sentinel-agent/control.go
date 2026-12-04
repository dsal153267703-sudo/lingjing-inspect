package main

import (
	"context"
	"errors"
	"net"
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
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			attempt, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
			err := guard.Pulse(attempt, a.cfg.GuardIPC)
			cancel()
			a.guardAlive.Store(err == nil)
		}
	}
}
func (a *agent) serveControl(ctx context.Context, listener net.Listener) {
	go func() { <-ctx.Done(); _ = listener.Close() }()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() == nil {
				a.cancel()
			}
			return
		}
		go a.serveControlConn(conn)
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
}
func (a *agent) handleLocal(request ipc.Request) ipc.Response {
	if err := request.Validate(); err != nil {
		return ipc.Response{Error: "invalid local request"}
	}
	if !a.guardAlive.Load() {
		return ipc.Response{Error: "guard unavailable"}
	}
	connected := a.client != nil && a.client.Connected()
	switch request.Action {
	case "challenge":
		if connected {
			return ipc.Response{Error: "offline challenge requires a disconnected manager"}
		}
		code, err := a.offline.Challenge()
		if err != nil {
			return ipc.Response{Error: boundError(err)}
		}
		return ipc.Response{OK: true, AgentID: a.cfg.AgentID, Challenge: code}
	case "exit":
		if request.Mode == "offline_challenge" {
			if connected {
				return ipc.Response{Error: "offline response requires a disconnected manager"}
			}
			p, err := a.offline.VerifyOffline(request.Challenge, request.Code, time.Now())
			if err != nil {
				return ipc.Response{Error: boundError(err), AttemptsRemaining: a.offline.RemainingAttempts(), AttemptsKnown: true}
			}
			return a.approveLocal(p)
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
func (a *agent) approveLocal(permit exitauth.ExitPermit) ipc.Response {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := a.acceptPermit(ctx, permit); err != nil {
		return ipc.Response{Error: boundError(err)}
	}
	return ipc.Response{OK: true, AgentID: a.cfg.AgentID}
}
func (a *agent) acceptPermit(ctx context.Context, permit exitauth.ExitPermit) error {
	if err := exitauth.VerifyPermit(a.secret, permit, a.cfg.AgentID, time.Now()); err != nil {
		return err
	}
	if err := guard.SendPermit(ctx, a.cfg.GuardIPC, permit); err != nil {
		return err
	}
	a.authorized.Store(true)
	if a.cancel != nil {
		a.cancel()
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
