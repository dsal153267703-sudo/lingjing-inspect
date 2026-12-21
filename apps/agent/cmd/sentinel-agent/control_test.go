package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/config"
	"sentinel-inspect/agent/internal/exitauth"
	"sentinel-inspect/agent/internal/ipc"
	"sentinel-inspect/agent/internal/protection"
	"sentinel-inspect/agent/internal/protocol"
	"sentinel-inspect/agent/internal/transport"
)

func frameForPermit(p exitauth.ExitPermit) protocol.ExitApproved {
	return protocol.ExitApproved{T: "exit_approved", ReqID: "req-1", ExitPermit: protocol.ExitPermit{AgentID: p.AgentID, AuthID: p.AuthID, ExpiresAt: p.ExpiresAt, Nonce: p.Nonce, Signature: p.Signature}}
}

func TestOnlinePermitShouldMatchPendingAndCurrentGrant(t *testing.T) {
	secret := bytes.Repeat([]byte{0x67}, 32)
	guardKey := bytes.Repeat([]byte{0x68}, 32)
	for _, tc := range []struct {
		name, pending, current, permit string
		until                          int64
	}{
		{"different signed authorization", "grant-a", "grant-a", "grant-b", time.Now().Add(time.Minute).UnixMilli()},
		{"superseded current grant", "grant-a", "grant-b", "grant-a", time.Now().Add(time.Minute).UnixMilli()},
		{"expired grant", "grant-a", "grant-a", "grant-a", time.Now().Add(-time.Minute).UnixMilli()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			replies := make(chan ipc.Response, 1)
			a := &agent{cfg: config.Config{AgentID: "agent-a"}, secret: secret, grantID: tc.current, grantUntil: tc.until, pending: map[string]pendingExit{"req-1": {authID: tc.pending, reply: replies}}}
			permit, err := exitauth.IssuePermit(guardKey, "agent-a", tc.permit, time.Now().Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if err = exitauth.VerifyPermit(guardKey, permit, "agent-a", time.Now()); err != nil {
				t.Fatal(err)
			}
			frames, err := a.handle(context.Background(), frameForPermit(permit))
			if err != nil || len(frames) != 0 {
				t.Fatalf("frames=%v err=%v", frames, err)
			}
			select {
			case reply := <-replies:
				if reply.OK || !strings.Contains(reply.Error, "authorization") {
					t.Fatalf("unexpected reply: %+v", reply)
				}
			default:
				t.Fatal("invalid permit did not complete the waiting request")
			}
			if a.authorized.Load() {
				t.Fatal("invalid permit authorized the agent")
			}
			if _, ok := a.pending["req-1"]; ok {
				t.Fatal("waiting request not retired")
			}
		})
	}
}

func TestUnsolicitedExitApprovedDoesNotGrant(t *testing.T) {
	secret := bytes.Repeat([]byte{0x61}, 32)
	guardKey := bytes.Repeat([]byte{0x62}, 32)
	permit, err := exitauth.IssuePermit(guardKey, "agent-a", "grant-a", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{cfg: config.Config{AgentID: "agent-a"}, secret: secret, grantID: "grant-a", grantUntil: time.Now().Add(time.Minute).UnixMilli(), pending: make(map[string]pendingExit)}
	if _, err = a.handle(context.Background(), frameForPermit(permit)); err != nil {
		t.Fatal(err)
	}
	if a.authorized.Load() {
		t.Fatal("unsolicited approval authorized the agent")
	}
}

func TestOfflineLocalChallengeFailsClosedWithoutGuard(t *testing.T) {
	secret := bytes.Repeat([]byte{0x64}, 32)
	wal, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.wal"), "agent-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	a := &agent{cfg: config.Config{AgentID: "agent-a", GuardIPC: filepath.Join(t.TempDir(), "missing-guard.sock")}, log: wal, secret: secret}
	a.guardAlive.Store(true)
	challenge := a.handleLocal(ipc.Request{Action: "challenge", Mode: "offline_challenge"})
	if challenge.OK || challenge.Challenge != "" {
		t.Fatalf("Agent minted a challenge without Guard: %+v", challenge)
	}
	events, err := wal.Events()
	if err != nil || len(events) != 0 {
		t.Fatalf("Agent wrote an offline authorization to its device WAL: events=%d err=%v", len(events), err)
	}
}

func TestUnexpectedStopWritesWALAndSendsSameIDOverPinnedWSS(t *testing.T) {
	testLiveStop(t, protection.UnexpectedStop, "abnormal_exit_attempt", "SIGTERM")
}

func TestHostShutdownSendsPlannedStopBeforeWSSCloses(t *testing.T) {
	testLiveStop(t, protection.HostShutdown, "guard_alert", "systemd-logind PrepareForShutdown")
}

func testLiveStop(t *testing.T, kind protection.StopKind, frameType, action string) {
	secret := bytes.Repeat([]byte{0x62}, 32)
	wal, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.wal"), "agent-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	alerts := make(chan []byte, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		if _, _, err = ws.ReadMessage(); err != nil {
			return
		}
		if err = ws.WriteJSON(protocol.Welcome{T: "welcome", AgentID: "agent-a", ServerTime: time.Now().UnixMilli()}); err != nil {
			return
		}
		for {
			_, payload, e := ws.ReadMessage()
			if e != nil {
				return
			}
			var header struct {
				T string `json:"t"`
			}
			if json.Unmarshal(payload, &header) == nil && header.T == frameType {
				alerts <- payload
				return
			}
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client := &transport.Client{URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/agent", Token: "fixture-token", CertPin: config.Fingerprint(srv.Certificate().Raw), RootCAs: roots, Hello: func() (protocol.Hello, error) {
		return protocol.Hello{T: "hello", AgentID: "agent-a", Hostname: "fixture", OSType: "linux", OSDistro: "fixture", OSArch: "amd64", IPAddrs: []string{}, AgentVersion: "1", BootID: "boot", PendingAudits: []protocol.PendingAudit{}}, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.RunOnce(ctx) }()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for !client.Connected() {
		select {
		case <-deadline.C:
			t.Fatal("pinned WSS did not connect")
		case <-time.After(10 * time.Millisecond):
		}
	}
	a := &agent{log: wal, client: client}
	a.auditStop(kind, action)
	select {
	case payload := <-alerts:
		var alert protocol.Alert
		if err = json.Unmarshal(payload, &alert); err != nil {
			t.Fatal(err)
		}
		stored, err := wal.Events()
		if err != nil || len(stored) != 1 {
			t.Fatalf("WAL events=%d err=%v", len(stored), err)
		}
		if alert.EventID != stored[0].EventID || alert.T != frameType || alert.SignalOrAction != action || alert.Detail["eventType"] != string(kind) || alert.Detail["walSignature"] != stored[0].Signature || alert.Detail["walSequence"] != float64(1) || alert.Detail["walPrevious"] != "" || strings.Contains(string(payload), "fixture-token") {
			t.Fatalf("unexpected live alert: %s", payload)
		}
		if kind == protection.HostShutdown {
			bootID, err := currentBootID()
			if err != nil || alert.Detail["bootId"] != bootID || stored[0].Detail["bootId"] != bootID {
				t.Fatalf("Agent shutdown claim lacks its real boot ID: alert=%v WAL=%v err=%v", alert.Detail["bootId"], stored[0].Detail["bootId"], err)
			}
		}
	case <-time.After(time.Second):
		t.Fatal("missing live stop alert")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("client did not stop")
	}
}
