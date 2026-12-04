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
			permit, err := exitauth.IssuePermit(secret, "agent-a", tc.permit, time.Now().Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if err = exitauth.VerifyPermit(secret, permit, "agent-a", time.Now()); err != nil {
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
	permit, err := exitauth.IssuePermit(secret, "agent-a", "grant-a", time.Now().Add(time.Minute))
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

func TestOfflineLocalChallengeAndFiveAttemptLock(t *testing.T) {
	secret := bytes.Repeat([]byte{0x64}, 32)
	wal, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.wal"), "agent-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	offline, err := exitauth.NewOfflineVerifier("agent-a", secret, wal)
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{cfg: config.Config{AgentID: "agent-a"}, log: wal, secret: secret, offline: offline}
	a.guardAlive.Store(true)
	challenge := a.handleLocal(ipc.Request{Action: "challenge", Mode: "offline_challenge"})
	if !challenge.OK || challenge.AgentID != "agent-a" || !exitauth.VerifyChallengeFormat(challenge.Challenge) {
		t.Fatalf("challenge response=%+v", challenge)
	}
	window := exitauth.Window(time.Now())
	correct, err := exitauth.OfflineCode(secret, "agent-a", challenge.Challenge, window)
	if err != nil {
		t.Fatal(err)
	}
	valid := make(map[string]bool)
	for _, offset := range []int64{-1, 0, 1} {
		code, e := exitauth.OfflineCode(secret, "agent-a", challenge.Challenge, window+offset)
		if e != nil {
			t.Fatal(e)
		}
		valid[code] = true
	}
	wrong := ""
	for _, candidate := range []string{"00000000", "11111111", "99999999"} {
		if !valid[candidate] {
			wrong = candidate
			break
		}
	}
	if wrong == "" {
		t.Fatal("unable to choose an invalid fixture code")
	}
	for n := 0; n < 5; n++ {
		response := a.handleLocal(ipc.Request{Action: "exit", Mode: "offline_challenge", Challenge: challenge.Challenge, Code: wrong})
		if response.OK || response.Error == "" || !response.AttemptsKnown || response.AttemptsRemaining != 4-n {
			t.Fatalf("attempt %d response=%+v", n+1, response)
		}
	}
	if response := a.handleLocal(ipc.Request{Action: "exit", Mode: "offline_challenge", Challenge: challenge.Challenge, Code: correct}); response.OK {
		t.Fatal("correct code bypassed five-attempt lock")
	}
	if response := a.handleLocal(ipc.Request{Action: "challenge", Mode: "offline_challenge"}); response.OK {
		t.Fatal("new challenge bypassed lock")
	}
	events, err := wal.Events()
	if err != nil || len(events) != 5 {
		t.Fatalf("events=%d err=%v", len(events), err)
	}
	for _, event := range events {
		if event.EventType != "exit_code_wrong" {
			t.Fatalf("unexpected event %s", event.EventType)
		}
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
