package guard

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/config"
	"sentinel-inspect/agent/internal/exitauth"
	"sentinel-inspect/agent/internal/ipc"
)

func fixture(t *testing.T) (*Supervisor, string) {
	t.Helper()
	secret := []byte(strings.Repeat("x", 32))
	dir := t.TempDir()
	log, err := auditlog.Open(filepath.Join(dir, "audit.wal"), "agent-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	address := filepath.Join(dir, "guard.sock")
	if runtime.GOOS == "windows" {
		address = fmt.Sprintf(`\\.\pipe\SentinelAgent-test-%d`, time.Now().UnixNano())
	}
	return &Supervisor{Config: config.Config{AgentID: "agent-a"}, Secret: secret, Audit: log}, address
}

func TestGuardRejectsUnapprovedExitAndAcceptsOnePermit(t *testing.T) {
	s, address := fixture(t)
	exited := make(chan error, 1)
	result := make(chan struct {
		approved bool
		reason   string
		err      error
	}, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		a, r, e := s.watch(ctx, address, os.Getpid(), exited)
		result <- struct {
			approved bool
			reason   string
			err      error
		}{a, r, e}
	}()
	var err error
	for attempt := 0; attempt < 50; attempt++ {
		err = Pulse(ctx, address)
		if err == nil {
			break
		}
		select {
		case observed := <-result:
			t.Fatalf("watch stopped before first pulse: %v; dial: %v", observed.err, err)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("guard pulse: %v", err)
	}
	permit, err := exitauth.IssuePermit(s.Secret, "agent-a", "auth-a", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err = SendPermit(ctx, address, permit); err != nil {
		t.Fatal(err)
	}
	if err = SendPermit(ctx, address, permit); err == nil {
		t.Fatal("permit was reusable")
	}
	exited <- nil
	observed := <-result
	if observed.err != nil || !observed.approved || observed.reason != "exit_code_0_without_permit" {
		t.Fatalf("watch outcome: %+v", observed)
	}
	entries, err := s.Audit.Events()
	if err != nil || len(entries) == 0 {
		t.Fatalf("missing signed permit event: %v %v", entries, err)
	}
}

func TestGuardExitWithoutPermit(t *testing.T) {
	s, address := fixture(t)
	exited := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		ok, _, err := s.watch(ctx, address, os.Getpid(), exited)
		if err != nil {
			result <- err
			return
		}
		if ok {
			result <- errors.New("unapproved exit accepted")
			return
		}
		result <- nil
	}()
	for attempt := 0; attempt < 50; attempt++ {
		if Pulse(ctx, address) == nil {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("watch failed before pulse: %v", err)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	exited <- errors.New("fixture process failure")
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestIncompleteIPCFrameDoesNotDelayKillEvidence(t *testing.T) {
	s, address := fixture(t)
	exited := make(chan error, 1)
	type outcome struct {
		approved bool
		reason   string
		err      error
	}
	result := make(chan outcome, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		approved, reason, err := s.watch(ctx, address, os.Getpid(), exited)
		result <- outcome{approved, reason, err}
	}()
	ready := false
	for attempt := 0; attempt < 50; attempt++ {
		if Pulse(ctx, address) == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("guard listener did not become ready")
	}
	conn, err := ipc.Dial(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(`{"action":`)); err != nil {
		t.Fatal(err)
	}
	// Let the authenticated peer enter JSON decoding, then model a killed child
	// while its last IPC frame remains incomplete. The old inline decoder would
	// wait up to two seconds before observing the exit channel.
	time.Sleep(25 * time.Millisecond)
	start := time.Now()
	exited <- errors.New("fixture child killed")
	select {
	case observed := <-result:
		if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
			t.Fatalf("kill evidence delayed %s by incomplete IPC frame", elapsed)
		}
		if observed.err != nil || observed.approved || observed.reason == "" {
			t.Fatalf("unexpected exit outcome: %+v", observed)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("kill evidence delayed beyond 100ms by incomplete IPC frame")
	}
}

func TestGuardReportUsesHTTPSPinAndBearer(t *testing.T) {
	secret := []byte(strings.Repeat("s", 32))
	reports := make(chan struct {
		Sequence  uint64
		Previous  string
		Signature string
	}, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agents/v1/abnormal-exit" || r.Header.Get("Authorization") != "Bearer fixture-token" || r.Method != "POST" {
			t.Errorf("wrong report request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var report struct {
			AgentID     string `json:"agentId"`
			EventID     string `json:"eventId"`
			EventType   string `json:"eventType"`
			Signature   string `json:"signature"`
			WalSequence uint64 `json:"walSequence"`
			WalPrevious string `json:"walPrevious"`
		}
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.AgentID != "agent-a" || report.EventID == "" || report.EventType != "guard_detected_kill" || len(report.Signature) != 64 {
			t.Errorf("invalid guard report: %+v %v", report, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reports <- struct {
			Sequence  uint64
			Previous  string
			Signature string
		}{report.WalSequence, report.WalPrevious, report.Signature}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	pin := sha256.Sum256(server.Certificate().Raw)
	s := &Supervisor{Config: config.Config{AgentID: "agent-a", ManagerURL: "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent", Token: "fixture-token", CertPin: fmt.Sprintf("%x", pin)}, RootCAs: pool}
	dir := t.TempDir()
	log, err := auditlog.Open(filepath.Join(dir, "audit.wal"), "agent-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	event, err := log.Append("guard_detected_kill", map[string]any{"action": "fixture"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.report(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if got := <-reports; got.Sequence != 1 || got.Previous != "" || got.Signature != event.Signature {
		t.Fatalf("first WAL metadata was not transmitted: %+v", got)
	}
	second, err := log.Append("guard_detected_kill", map[string]any{"action": "second"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.report(context.Background(), second); err != nil {
		t.Fatal(err)
	}
	if got := <-reports; got.Sequence != 2 || got.Previous != event.Signature || got.Signature != second.Signature {
		t.Fatalf("successor WAL metadata was not transmitted: %+v", got)
	}
	s.Config.CertPin = strings.Repeat("0", 64)
	if err = s.report(context.Background(), event); err == nil {
		t.Fatal("accepted wrong TLS pin")
	}
}
