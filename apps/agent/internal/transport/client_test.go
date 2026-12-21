package transport

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"sentinel-inspect/agent/internal/config"
	"sentinel-inspect/agent/internal/protocol"
)

func TestPinnedWSSHelloHeartbeatAndNoManagerCredentialLeak(t *testing.T) {
	var hellos, beats atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ws/agent" || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Errorf("bad URL %s", r.URL.Redacted())
			http.Error(w, "bad request", 400)
			return
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		_, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var hello map[string]any
		if err := json.Unmarshal(data, &hello); err != nil {
			t.Error(err)
			return
		}
		if hello["t"] != "hello" || hello["agentId"] != "agent-a" || hello["pendingAudits"] == nil || strings.Contains(string(data), "fixture-token") {
			t.Errorf("bad hello shape: %s", data)
			return
		}
		hellos.Add(1)
		if err := ws.WriteJSON(protocol.Welcome{T: "welcome", AgentID: "agent-a", ServerTime: 1}); err != nil {
			return
		}
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var f map[string]any
			if err := json.Unmarshal(data, &f); err == nil && f["t"] == "hb" {
				beats.Add(1)
				return
			}
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	hello := protocol.Hello{T: "hello", AgentID: "agent-a", Hostname: "fixture", OSType: "linux", OSDistro: "fixture", OSArch: "amd64", IPAddrs: []string{}, AgentVersion: "1", GuardEnabled: true, BootID: "boot-a", PendingAudits: []protocol.PendingAudit{}}
	c := Client{URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/agent", Token: "fixture-token", CertPin: config.Fingerprint(srv.Certificate().Raw), RootCAs: roots, Hello: func() (protocol.Hello, error) { return hello, nil }, HeartbeatInterval: 10 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = c.RunOnce(ctx) // server intentionally closes after receiving a heartbeat
	if hellos.Load() != 1 || beats.Load() < 1 {
		t.Fatalf("hellos=%d beats=%d", hellos.Load(), beats.Load())
	}
	c.URL += "?token=fixture-token"
	if err := c.Validate(); err == nil {
		t.Fatal("manager URL with token-bearing query accepted")
	}
	c.URL = strings.TrimSuffix(c.URL, "?token=fixture-token")
	c.CertPin = strings.Repeat("0", 64)
	if err := c.RunOnce(ctx); err == nil {
		t.Fatal("wrong TLS pin accepted")
	}
}
func TestWelcomeRejectsAnyUnsolicitedDeviceSecret(t *testing.T) {
	var attempts atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		if _, _, err := ws.ReadMessage(); err != nil {
			return
		}
		providedByte := byte(0x62)
		if attempts.Add(1) > 1 {
			providedByte = 0x63
		}
		_ = ws.WriteJSON(map[string]any{
			"t": "welcome", "agentId": "agent-a", "serverTime": 1, "offlineExitEnabled": false,
			"deviceSecret": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{providedByte}, 32)),
		})
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c := Client{
		URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/agent", Token: "fixture-token",
		CertPin: config.Fingerprint(srv.Certificate().Raw), RootCAs: roots,
		Hello: func() (protocol.Hello, error) {
			return protocol.Hello{T: "hello", AgentID: "agent-a", Hostname: "fixture", OSType: "linux", OSDistro: "fixture", OSArch: "amd64", IPAddrs: []string{}, AgentVersion: "1", BootID: "boot-a", PendingAudits: []protocol.PendingAudit{}}, nil
		},
	}
	for _, name := range []string{"same_as_provisioned_key", "different_key"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := c.RunOnce(ctx); err == nil || !strings.Contains(err.Error(), `invalid frame field "deviceSecret"`) {
				t.Fatalf("unsolicited manager secret was accepted: %v", err)
			}
			if c.Connected() {
				t.Fatal("unsolicited manager secret established a session")
			}
		})
	}
}
func TestManagerFrameNeverReachesHandlerBeforeWelcome(t *testing.T) {
	var handled atomic.Bool
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		_, _, _ = ws.ReadMessage()
		_ = ws.WriteJSON(protocol.ReadOnlyProbe{T: "readonly_probe", ReqID: "q", ProbeKey: "service_version", Params: map[string]any{"service": "sshd"}, TimeoutMS: 1000})
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c := Client{URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/agent", Token: "fixture-token", CertPin: config.Fingerprint(srv.Certificate().Raw), RootCAs: roots, Hello: func() (protocol.Hello, error) {
		return protocol.Hello{T: "hello", AgentID: "a", Hostname: "fixture", OSType: "linux", OSDistro: "fixture", OSArch: "amd64", IPAddrs: []string{}, AgentVersion: "1", BootID: "boot", PendingAudits: []protocol.PendingAudit{}}, nil
	}, Handle: func(context.Context, any) ([]any, error) { handled.Store(true); return nil, nil }}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.RunOnce(ctx); err == nil {
		t.Fatal("task accepted before welcome")
	}
	if handled.Load() {
		t.Fatal("handler ran before identity binding")
	}
}

func TestHandshakeWaitRespectsContextCancellation(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		_, _, _ = ws.ReadMessage()
		_, _, _ = ws.ReadMessage()
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c := Client{URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/agent", Token: "fixture-token", CertPin: config.Fingerprint(srv.Certificate().Raw), RootCAs: roots, Hello: func() (protocol.Hello, error) {
		return protocol.Hello{T: "hello", AgentID: "a", Hostname: "fixture", OSType: "linux", OSDistro: "fixture", OSArch: "amd64", IPAddrs: []string{}, AgentVersion: "1", BootID: "boot", PendingAudits: []protocol.PendingAudit{}}, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := c.RunOnce(ctx); err == nil {
		t.Fatal("missing welcome accepted")
	}
	if time.Since(start) > time.Second {
		t.Fatal("cancellation did not release welcome read")
	}
}

func TestSubmitAndOutboundRejectDisconnectedWithoutLosingCode(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	received := make(chan string, 2)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		_, _, err = ws.ReadMessage()
		if err != nil {
			return
		}
		if err = ws.WriteJSON(protocol.Welcome{T: "welcome", AgentID: "a", ServerTime: 1}); err != nil {
			return
		}
		for i := 0; i < 2; i++ {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			received <- string(data)
		}
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	outgoing := make(chan Outbound)
	c := Client{URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/agent", Token: "fixture-token", CertPin: config.Fingerprint(srv.Certificate().Raw), RootCAs: roots, Outgoing: outgoing, Hello: func() (protocol.Hello, error) {
		return protocol.Hello{T: "hello", AgentID: "a", Hostname: "fixture", OSType: "linux", OSDistro: "fixture", OSArch: "amd64", IPAddrs: []string{}, AgentVersion: "1", BootID: "boot", PendingAudits: []protocol.PendingAudit{}}, nil
	}}
	frame := protocol.ExitVerify{T: "exit_verify", ReqID: "q", AuthID: "auth", Code: "01234567", Mode: "online"}
	if err := c.Submit(context.Background(), frame); !errors.Is(err, ErrDisconnected) {
		t.Fatalf("disconnected submit: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.RunOnce(ctx) }()
	for !c.Connected() {
		select {
		case err := <-done:
			t.Fatalf("session ended before welcome: %v", err)
		case <-ctx.Done():
			t.Fatal("session did not bind")
		case <-time.After(5 * time.Millisecond):
		}
	}
	if err := c.Submit(ctx, frame); err != nil {
		t.Fatal(err)
	}
	ack := make(chan error, 1)
	select {
	case outgoing <- Outbound{Frame: frame, Receipt: ack}:
	case <-ctx.Done():
		t.Fatal("outgoing was not consumed")
	}
	select {
	case err := <-ack:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("missing outbound receipt")
	}
	for i := 0; i < 2; i++ {
		select {
		case raw := <-received:
			var decoded map[string]any
			if err := json.Unmarshal([]byte(raw), &decoded); err != nil || decoded["t"] != "exit_verify" || decoded["code"] != "01234567" {
				t.Fatalf("raw=%s err=%v", raw, err)
			}
		case <-ctx.Done():
			t.Fatal("missing wire frame")
		}
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("session did not close")
	}
	if c.Connected() {
		t.Fatal("client still claims connected")
	}
	if err := c.Submit(ctx, frame); !errors.Is(err, ErrDisconnected) {
		t.Fatalf("post-close submit: %v", err)
	}
}

func TestHalfOpenConnectionReadDeadlineClosesDeadSession(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	releaseServer := make(chan struct{})
	defer close(releaseServer)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		if _, _, err := ws.ReadMessage(); err != nil {
			return
		}
		if err := ws.WriteJSON(protocol.Welcome{T: "welcome", AgentID: "a", ServerTime: 1}); err != nil {
			return
		}
		// Stop reading from the socket so the server never sends Pong replies,
		// simulating a silently blackholed / half-open network link.
		<-releaseServer
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	c := Client{
		URL:               "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/agent",
		Token:             "fixture-token",
		CertPin:           config.Fingerprint(srv.Certificate().Raw),
		RootCAs:           roots,
		HeartbeatInterval: 30 * time.Millisecond,
		ReadTimeout:       120 * time.Millisecond,
		Hello: func() (protocol.Hello, error) {
			return protocol.Hello{T: "hello", AgentID: "a", Hostname: "fixture", OSType: "linux", OSDistro: "fixture", OSArch: "amd64", IPAddrs: []string{}, AgentVersion: "1", BootID: "boot", PendingAudits: []protocol.PendingAudit{}}, nil
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	err := c.RunOnce(ctx)
	if err == nil {
		t.Fatal("expected read deadline error on blackholed session")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("half-open session took too long to close: %s", elapsed)
	}
}
