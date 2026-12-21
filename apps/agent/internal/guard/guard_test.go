package guard

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/bootid"
	"sentinel-inspect/agent/internal/config"
	"sentinel-inspect/agent/internal/exitauth"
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
	return &Supervisor{Config: config.Config{AgentID: "agent-a"}, Secret: secret, Audit: log, AgentUID: uint32(os.Geteuid())}, address
}

func TestConfirmedHostShutdownDoesNotMisclassifyChildExit(t *testing.T) {
	never := func() bool { return false }
	panicProbe := func() bool { panic("quick/await probe must not run after trusted logind latch") }
	if !confirmedHostShutdown("exit_code_0_without_permit", func() bool { return true }, panicProbe, panicProbe) {
		t.Fatal("trusted logind shutdown was misreported as an unpermitted child exit")
	}
	if !confirmedHostShutdown("signal_terminated", never, never, func() bool { return true }) {
		t.Fatal("late systemd shutdown state was missed during service SIGTERM")
	}
	if confirmedHostShutdown("signal_terminated", never, never, never) {
		t.Fatal("ordinary service SIGTERM bypassed the guard audit")
	}
	if confirmedHostShutdown("exit_code_0_without_permit", never, never, never) {
		t.Fatal("clean child exit without permit bypassed the guard audit")
	}
	for _, reason := range []string{"signal_killed", "exit_code_1"} {
		if confirmedHostShutdown(reason, never, never, panicProbe) {
			t.Fatalf("unauthorized %s bypassed the guard audit", reason)
		}
	}
}

func TestGuardRejectsUnapprovedExitAndAcceptsOnePermit(t *testing.T) {
	s, address := fixture(t)
	exited := make(chan error, 1)
	result := make(chan struct {
		approved bool
		reason   string
		err      error
	}, 2)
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
	forged, err := exitauth.IssuePermit([]byte(strings.Repeat("d", 32)), "agent-a", "auth-a", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := SendPermit(ctx, address, forged); err == nil {
		t.Fatal("Agent deviceSecret forged a Guard ExitPermit")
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

func TestConsumedPermitCannotSuspendGuardWatchdogIndefinitely(t *testing.T) {
	s, address := fixture(t)
	s.guardSessionNonce = strings.Repeat("a", 32)
	s.ApprovedExitGrace = 3 * time.Second
	s.WatchTickInterval = 10 * time.Millisecond
	s.PulseStaleTimeout = 10 * time.Second
	exited := make(chan error, 1)
	type watchResult struct {
		approved bool
		reason   string
		err      error
	}
	result := make(chan watchResult, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		approved, reason, err := s.watch(ctx, address, os.Getpid(), exited)
		result <- watchResult{approved, reason, err}
	}()
	ready := false
	for attempt := 0; attempt < 100; attempt++ {
		if Pulse(ctx, address) == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("Guard IPC did not become ready")
	}
	permit, err := exitauth.IssuePermit(s.Secret, "agent-a", "auth-deadline", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := SendPermit(ctx, address, permit); err != nil {
		t.Fatalf("valid permit rejected: %v", err)
	}
	acceptedAt := time.Now()
	time.Sleep(1500 * time.Millisecond)
	beforeReplay, err := s.Audit.Events()
	if err != nil || len(beforeReplay) != 1 || beforeReplay[0].EventType != "exit_authorized" {
		t.Fatalf("valid permit did not remain in its short exit window: %+v err=%v", beforeReplay, err)
	}
	if err := SendPermit(ctx, address, permit); err == nil {
		t.Fatal("consumed permit was reusable before the exit deadline")
	}
	// The rejected replay must not renew the original three-second window.
	// Leave an 800ms scheduler allowance but less than the 1.5s that a
	// mistakenly renewed window would add.
	deadline := acceptedAt.Add(3800 * time.Millisecond)
	for {
		events, err := s.Audit.Events()
		if err != nil {
			t.Fatal(err)
		}
		if len(events) >= 2 {
			if events[0].EventType != "exit_authorized" || events[1].EventType != "tamper_detected" ||
				events[1].Detail["signalOrAction"] != "permit_exit_deadline_exceeded" ||
				events[1].Detail["authId"] != permit.AuthID || events[1].Detail["permitNonce"] != permit.Nonce ||
				events[1].Detail["guardSessionHash"] != fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Repeat("a", 32)))) {
				t.Fatalf("unexpected permit timeout WAL: %+v", events)
			}
			if _, exposed := events[1].Detail["guardSessionNonce"]; exposed {
				t.Fatal("expired permit evidence exposed the raw Guard session nonce")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Guard did not durably report the expired exit window")
		}
		time.Sleep(10 * time.Millisecond)
	}
	exited <- nil
	observed := <-result
	if observed.err != nil || observed.approved || observed.reason != "exit_code_0_without_permit" {
		t.Fatalf("late child exit was treated as authorized: %+v", observed)
	}
}

func TestGuardOnlinePermitFailsClosedWithoutIndependentSessionRefresh(t *testing.T) {
	s, address := fixture(t)
	s.GuardSessionPath = filepath.Join(t.TempDir(), "guard.wal.session")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	exited := make(chan error, 1)
	result := make(chan bool, 1)
	go func() {
		approved, _, _ := s.watch(ctx, address, os.Getpid(), exited)
		result <- approved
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
		t.Fatal("Guard IPC did not become ready")
	}
	permit, err := exitauth.IssuePermit(s.Secret, "agent-a", "auth-a", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := SendPermit(ctx, address, permit); err == nil {
		t.Fatal("Guard accepted an online permit without a fresh authenticated manager generation")
	}
	exited <- errors.New("child stopped")
	if <-result {
		t.Fatal("Guard treated the child as authorized after missing manager generation")
	}
	events, err := s.Audit.Events()
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.EventType == "exit_authorized" {
			t.Fatal("failed online permit left a false authorized event")
		}
	}
}

func TestGuardOfflineApprovalRequiresGuardOnlyCodeAndPersistsRelease(t *testing.T) {
	s, address := fixture(t)
	// This models a cold OS reboot while fully disconnected: no independent
	// heartbeat can supply a new manager generation, but D2 local exit and its
	// immutable Guard WAL evidence must still work.
	s.GuardSessionPath = filepath.Join(t.TempDir(), "guard.wal.session")
	exited := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type outcome struct {
		approved bool
		err      error
	}
	result := make(chan outcome, 1)
	go func() {
		approved, _, err := s.watch(ctx, address, os.Getpid(), exited)
		result <- outcome{approved, err}
	}()
	ready := false
	for attempt := 0; attempt < 50; attempt++ {
		if PulseWithStatus(ctx, address, false) == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("Guard IPC unavailable")
	}
	challenge, err := OfflineChallenge(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	wrongKeyCode, err := exitauth.OfflineCode([]byte(strings.Repeat("d", 32)), "agent-a", challenge, exitauth.Window(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyOffline(ctx, address, challenge, wrongKeyCode); err == nil {
		t.Fatal("Agent deviceSecret derived a valid Guard offline code")
	}
	code, err := exitauth.OfflineCode(s.Secret, "agent-a", challenge, exitauth.Window(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyOffline(ctx, address, challenge, code); err != nil {
		t.Fatalf("Guard-only offline code rejected: %v", err)
	}
	exited <- nil
	observed := <-result
	if observed.err != nil || !observed.approved {
		t.Fatalf("Guard did not authorize locally: %+v", observed)
	}
	events, err := s.Audit.Events()
	if err != nil || len(events) != 3 || events[0].EventType != "exit_code_wrong" || events[1].EventType != "offline_exit_reported" || events[2].EventType != "exit_authorized" {
		t.Fatalf("Guard offline release WAL chain invalid: %+v err=%v", events, err)
	}
	if _, present := events[1].Detail["guardSessionNonce"]; present {
		t.Fatal("disconnected cold boot invented a manager session generation")
	}
	if _, present := events[2].Detail["guardSessionNonce"]; present {
		t.Fatal("disconnected cold boot final authorization invented a manager session generation")
	}
}

func TestGuardOwnsOfflineChallengeAndFiveAttemptLock(t *testing.T) {
	s, address := fixture(t)
	exited := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type outcome struct {
		approved bool
		err      error
	}
	result := make(chan outcome, 1)
	go func() {
		approved, _, err := s.watch(ctx, address, os.Getpid(), exited)
		result <- outcome{approved, err}
	}()
	ready := false
	for attempt := 0; attempt < 50; attempt++ {
		if PulseWithStatus(ctx, address, false) == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("Guard IPC unavailable")
	}
	challenge, err := OfflineChallenge(ctx, address)
	if err != nil || !exitauth.VerifyChallengeFormat(challenge) {
		t.Fatalf("Guard challenge = %q, %v", challenge, err)
	}
	code, err := exitauth.OfflineCode(s.Secret, "agent-a", challenge, exitauth.Window(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	wrong := "00000000"
	if wrong == code {
		wrong = "11111111"
	}
	for n := 0; n < 5; n++ {
		remaining, known, error := VerifyOffline(ctx, address, challenge, wrong)
		if error == nil || !known || remaining != 4-n {
			t.Fatalf("wrong attempt %d: remaining=%d known=%t err=%v", n+1, remaining, known, error)
		}
	}
	if _, _, err := VerifyOffline(ctx, address, challenge, code); err == nil {
		t.Fatal("correct code bypassed Guard's durable five-attempt lock")
	}
	if _, err := OfflineChallenge(ctx, address); err == nil {
		t.Fatal("new challenge bypassed Guard lock")
	}
	exited <- errors.New("fixture child stopped")
	observed := <-result
	if observed.err != nil || observed.approved {
		t.Fatalf("Guard authorized after lock: %+v", observed)
	}
	events, err := s.Audit.Events()
	if err != nil || len(events) != 5 {
		t.Fatalf("Guard WAL events=%d err=%v", len(events), err)
	}
	for _, event := range events {
		if event.EventType != "exit_code_wrong" {
			t.Fatalf("unexpected Guard event %s", event.EventType)
		}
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
	conn, err := dialGuardPipe(ctx, address)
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
	bearerMAC := hmac.New(sha256.New, secret)
	_, _ = bearerMAC.Write([]byte("GUARD_HTTP_BEARER_V2"))
	guardBearer := "Bearer " + hex.EncodeToString(bearerMAC.Sum(nil))
	reports := make(chan struct {
		Sequence  uint64
		Previous  string
		Signature string
	}, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agents/v1/abnormal-exit" || r.Header.Get("Authorization") != guardBearer || r.Method != "POST" {
			t.Errorf("wrong report request: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var report struct {
			AgentID         string `json:"agentId"`
			GuardKeyVersion int    `json:"guardKeyVersion"`
			EventID         string `json:"eventId"`
			EventType       string `json:"eventType"`
			Signature       string `json:"signature"`
			WalSequence     uint64 `json:"walSequence"`
			WalPrevious     string `json:"walPrevious"`
		}
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.AgentID != "agent-a" || report.GuardKeyVersion != 2 || report.EventID == "" || report.EventType != "guard_detected_kill" || len(report.Signature) != 64 {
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
	s := &Supervisor{Config: config.Config{AgentID: "agent-a", ManagerURL: "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent", Token: "fixture-token", CertPin: fmt.Sprintf("%x", pin)}, RootCAs: pool, Secret: secret}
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

func TestGuardHeartbeatUsesIndependentKeyAndFreshNonce(t *testing.T) {
	secret := []byte(strings.Repeat("g", 32))
	bearerMAC := hmac.New(sha256.New, secret)
	_, _ = bearerMAC.Write([]byte("GUARD_HTTP_BEARER_V2"))
	expectedBearer := "Bearer " + hex.EncodeToString(bearerMAC.Sum(nil))
	nonces := make(map[string]bool)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agents/v1/guard-heartbeat" || r.Header.Get("Authorization") != expectedBearer {
			t.Errorf("invalid Guard heartbeat endpoint or Bearer")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var proof struct {
			AgentID    string `json:"agentId"`
			BootID     string `json:"bootId"`
			Nonce      string `json:"nonce"`
			OccurredAt int64  `json:"occurredAt"`
			Signature  string `json:"signature"`
		}
		if err := json.NewDecoder(r.Body).Decode(&proof); err != nil {
			t.Errorf("decode heartbeat: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if proof.AgentID != "agent-a" || len(proof.Nonce) != 32 || nonces[proof.Nonce] || proof.BootID == "" || proof.OccurredAt <= 0 {
			t.Errorf("invalid or reused Guard heartbeat fields: %+v", proof)
		}
		nonces[proof.Nonce] = true
		mac := hmac.New(sha256.New, secret)
		_, _ = fmt.Fprintf(mac, "GUARD_HEARTBEAT_V2|%s|%s|%s|%d", proof.AgentID, proof.BootID, proof.Nonce, proof.OccurredAt)
		if !hmac.Equal([]byte(proof.Signature), []byte(hex.EncodeToString(mac.Sum(nil)))) {
			t.Error("Guard heartbeat signature mismatch")
		}
		_, _ = w.Write([]byte(`{"ok":true,"lastGuardHeartbeatAt":1,"guardSessionNonce":"0123456789abcdef0123456789abcdef"}`))
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	pin := sha256.Sum256(server.Certificate().Raw)
	s := &Supervisor{Config: config.Config{AgentID: "agent-a", ManagerURL: "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent", CertPin: fmt.Sprintf("%x", pin), Token: "agent-token-must-not-be-used"}, Secret: secret, RootCAs: pool}
	for range 2 {
		if err := s.SendHeartbeat(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(nonces) != 2 {
		t.Fatalf("distinct heartbeats = %d", len(nonces))
	}
	if got := s.currentSessionNonce(); got != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("Guard did not retain the manager's authenticated session generation: %q", got)
	}
}

func TestGuardRejectsUnboundHeartbeatResponse(t *testing.T) {
	secret := []byte(strings.Repeat("g", 32))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true,"lastGuardHeartbeatAt":1}`))
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	pin := sha256.Sum256(server.Certificate().Raw)
	s := &Supervisor{Config: config.Config{AgentID: "agent-a", ManagerURL: "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent", CertPin: fmt.Sprintf("%x", pin)}, Secret: secret, RootCAs: pool}
	const retained = "0123456789abcdef0123456789abcdef"
	if err := s.persistSessionNonce(retained); err != nil {
		t.Fatal(err)
	}
	if err := s.SendHeartbeat(context.Background()); err == nil || s.currentSessionNonce() != retained {
		t.Fatal("heartbeat without a manager session generation was accepted")
	}
}

func TestGuardHeartbeatResponsesCannotRollBackSessionGeneration(t *testing.T) {
	const older = "0123456789abcdef0123456789abcdef"
	const current = "1123456789abcdef0123456789abcdef"
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			close(firstEntered)
			<-releaseFirst
			_, _ = fmt.Fprintf(w, `{"ok":true,"guardSessionNonce":%q}`, older)
			return
		}
		_, _ = fmt.Fprintf(w, `{"ok":true,"guardSessionNonce":%q}`, current)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	pin := sha256.Sum256(server.Certificate().Raw)
	s := &Supervisor{Config: config.Config{AgentID: "agent-a", ManagerURL: "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent", CertPin: fmt.Sprintf("%x", pin)}, Secret: []byte(strings.Repeat("g", 32)), RootCAs: pool}
	results := make(chan error, 2)
	go func() { results <- s.SendHeartbeat(context.Background()) }()
	select {
	case <-firstEntered:
	case <-time.After(time.Second):
		t.Fatal("first heartbeat did not reach manager")
	}
	go func() { results <- s.SendHeartbeat(context.Background()) }()
	time.Sleep(50 * time.Millisecond)
	if requests.Load() != 1 {
		t.Fatal("second heartbeat raced ahead of the first authenticated response")
	}
	close(releaseFirst)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if got := s.currentSessionNonce(); got != current {
		t.Fatalf("late old heartbeat response rolled back manager generation: %q", got)
	}
}

func TestGuardShutdownWALBindsCachedManagerSession(t *testing.T) {
	s, _ := fixture(t)
	const generation = "0123456789abcdef0123456789abcdef"
	if err := s.persistSessionNonce(generation); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordHostShutdown("trusted system shutdown"); err != nil {
		t.Fatal(err)
	}
	events, err := s.Audit.Events()
	if err != nil || len(events) != 1 || events[0].Detail["guardSessionNonce"] != generation {
		t.Fatalf("signed shutdown WAL lacks its manager generation: %+v, %v", events, err)
	}
}

func TestHostShutdownReportsPersistedSignedEventOverPinnedHTTPS(t *testing.T) {
	s, _ := fixture(t)
	agentEvent, err := s.Audit.Append("host_shutdown", map[string]any{"source": "agent"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	type reportEvent struct {
		AgentID     string         `json:"agentId"`
		EventType   string         `json:"eventType"`
		Detail      map[string]any `json:"detail"`
		Signature   string         `json:"signature"`
		WalSequence uint64         `json:"walSequence"`
		WalPrevious string         `json:"walPrevious"`
	}
	type reportBatch struct {
		AgentID string        `json:"agentId"`
		Events  []reportEvent `json:"events"`
	}
	reports := make(chan reportBatch, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		bearerMAC := hmac.New(sha256.New, s.Secret)
		_, _ = bearerMAC.Write([]byte("GUARD_HTTP_BEARER_V2"))
		if r.Method != http.MethodPost || r.URL.Path != "/api/agents/v1/abnormal-exit" || r.Header.Get("Authorization") != "Bearer "+hex.EncodeToString(bearerMAC.Sum(nil)) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var report reportBatch
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reports <- report
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	pin := sha256.Sum256(server.Certificate().Raw)
	s.Config.ManagerURL = "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent"
	s.Config.Token = "fixture-token"
	s.Config.CertPin = fmt.Sprintf("%x", pin)
	s.RootCAs = pool
	done := make(chan error, 2)
	go func() { done <- s.RecordHostShutdown("systemd-logind PrepareForShutdown") }()
	go func() { done <- s.RecordHostShutdown("child exit while systemd stopping") }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("signed host shutdown report was not sent before return")
	}
	select {
	case err := <-done:
		t.Fatalf("host shutdown returned before HTTPS acknowledgement: %v", err)
	default:
	}
	close(release)
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("host shutdown did not finish after HTTPS acknowledgement")
		}
	}
	events, err := s.Audit.Events()
	if err != nil || len(events) != 2 || calls.Load() != 1 {
		t.Fatalf("host shutdown was not deduplicated: WAL=%d HTTPS=%d err=%v", len(events), calls.Load(), err)
	}
	select {
	case report := <-reports:
		if report.AgentID != "agent-a" || len(report.Events) != 2 {
			t.Fatalf("invalid signed shutdown batch: agent=%q events=%d", report.AgentID, len(report.Events))
		}
		prefix := report.Events[0]
		if prefix.AgentID != report.AgentID || prefix.EventType != "host_shutdown" || prefix.Detail["source"] != "agent" || prefix.WalSequence != 1 || prefix.WalPrevious != "" || prefix.Signature != agentEvent.Signature {
			t.Fatalf("agent predecessor was not included in contiguous batch: source=%v seq=%d prev=%q matchingSignature=%t", prefix.Detail["source"], prefix.WalSequence, prefix.WalPrevious, prefix.Signature == agentEvent.Signature)
		}
		got := report.Events[1]
		if got.AgentID != report.AgentID || got.EventType != "host_shutdown" || got.Detail["source"] != "guard" || got.WalSequence != 2 || got.WalPrevious != agentEvent.Signature || got.Signature != events[1].Signature {
			t.Fatalf("invalid signed shutdown report: type=%q seq=%d prev=%q matchingSignature=%t", got.EventType, got.WalSequence, got.WalPrevious, got.Signature == events[1].Signature)
		}
	default:
		t.Fatal("host shutdown returned without a live HTTPS report")
	}
}

func TestHostShutdownHTTPFailureStillKeepsSignedWAL(t *testing.T) {
	s, _ := fixture(t)
	// No trusted manager URL is available. A live report failure cannot turn a
	// real host shutdown into a kill allegation or discard its WAL evidence.
	if err := s.RecordHostShutdown("systemd stopping"); err != nil {
		t.Fatal(err)
	}
	events, err := s.Audit.Events()
	if err != nil || len(events) != 1 || events[0].EventType != "host_shutdown" || len(events[0].Signature) != 64 {
		t.Fatalf("shutdown WAL lost after HTTP failure: count=%d err=%v", len(events), err)
	}
	wantBoot, bootErr := bootid.Current()
	if bootErr != nil {
		wantBoot = "" // Unavailable OS API remains an unverified signed audit, never a false proof.
	}
	if events[0].Detail["bootId"] != wantBoot {
		t.Fatalf("Guard WAL boot binding mismatch: got %v, expected %q (OS error %v)", events[0].Detail["bootId"], wantBoot, bootErr)
	}
}

func TestHostShutdownAppendFailureIsNotSilentlyAccepted(t *testing.T) {
	s, _ := fixture(t)
	if err := s.Audit.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordHostShutdown("systemd stopping"); err == nil {
		t.Fatal("host shutdown without a durable signed WAL was accepted")
	}
	if err := s.RecordHostShutdown("second observer"); err == nil {
		t.Fatal("duplicate observer hid the first WAL append failure")
	}
}

func TestHostShutdownBatchDoesNotSkipLongSignedPredecessorChain(t *testing.T) {
	s, _ := fixture(t)
	for index := 0; index < 129; index++ {
		if _, err := s.Audit.Append("tamper_detected", map[string]any{"source": "agent", "index": index}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	type reportEvent struct {
		AgentID     string         `json:"agentId"`
		EventType   string         `json:"eventType"`
		Detail      map[string]any `json:"detail"`
		Signature   string         `json:"signature"`
		WalSequence uint64         `json:"walSequence"`
		WalPrevious string         `json:"walPrevious"`
	}
	received := make(chan []reportEvent, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report struct {
			AgentID string        `json:"agentId"`
			Events  []reportEvent `json:"events"`
		}
		if r.ContentLength > maxHostShutdownBatchBytes || json.NewDecoder(r.Body).Decode(&report) != nil || report.AgentID != "agent-a" || len(report.Events) == 0 || len(report.Events) > maxHostShutdownBatchEvents {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- report.Events
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	pin := sha256.Sum256(server.Certificate().Raw)
	s.Config.ManagerURL = "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent"
	s.Config.Token = "fixture-token"
	s.Config.CertPin = fmt.Sprintf("%x", pin)
	s.RootCAs = pool
	if err := s.RecordHostShutdown("systemd stopping"); err != nil {
		t.Fatal(err)
	}
	batches := make([][]reportEvent, 0, 2)
	for range 2 {
		select {
		case batch := <-received:
			batches = append(batches, batch)
		case <-time.After(time.Second):
			t.Fatal("missing bounded signed WAL batch")
		}
	}
	if len(batches) != 2 || len(batches[0]) != 128 || len(batches[1]) != 2 {
		t.Fatalf("expected contiguous 128+2 signed WAL batches, got %d batches", len(batches))
	}
	previous := ""
	sequence := uint64(1)
	for _, batch := range batches {
		for _, event := range batch {
			if event.AgentID != "agent-a" || event.WalSequence != sequence || event.WalPrevious != previous || len(event.Signature) != 64 {
				t.Fatalf("WAL batch gap or link mismatch at seq %d: got=%d previousMatch=%t", sequence, event.WalSequence, event.WalPrevious == previous)
			}
			previous = event.Signature
			sequence++
		}
	}
	last := batches[1][1]
	if sequence != 131 || last.EventType != "host_shutdown" || last.Detail["source"] != "guard" {
		t.Fatalf("host shutdown was not final Guard record: nextSeq=%d type=%q source=%v", sequence, last.EventType, last.Detail["source"])
	}
}

func TestClassifyKillerProcessAndOfflineReason(t *testing.T) {
	label, prio := classifyKillerProcess("Taskmgr.exe", "", 4321)
	if label != "任务管理器 (Taskmgr.exe)" || prio < 90 {
		t.Fatalf("unexpected taskmgr classification: %q %d", label, prio)
	}
	label2, prio2 := classifyKillerProcess("kill", "kill -9 4321", 4321)
	if label2 != "命令行强杀工具 (kill)" || prio2 <= prio {
		t.Fatalf("expected targeted kill to outrank generic taskmgr: %q %d", label2, prio2)
	}
	label3, prio3 := classifyKillerProcess("sentinel-agent.exe", "sentinel-agent.exe", 4321)
	if label3 != "" || prio3 != 0 {
		t.Fatalf("must ignore sentinel own binaries: %q %d", label3, prio3)
	}
	trayLabel, trayPrio := classifyKillerProcess("sentinel-tray", "sentinel-tray --ipc /run/sentinel-agent/control.sock", 4321)
	if trayLabel != "" || trayPrio != 0 {
		t.Fatalf("tray IPC path must not be misclassified as a killer: %q %d", trayLabel, trayPrio)
	}
	reason := formatOfflineReason("exit_code_1", label, 8888)
	if !strings.Contains(reason, "任务管理器 (Taskmgr.exe)") || !strings.Contains(reason, "8888") {
		t.Fatalf("unexpected formatted reason: %q", reason)
	}
	fallback := formatOfflineReason("signal_killed", "", 0)
	if !strings.Contains(fallback, "SIGKILL") || !strings.Contains(fallback, "未核实") {
		t.Fatalf("unexpected fallback reason: %q", fallback)
	}
	unknown := detectKiller(4321, "signal_killed")
	if unknown.App != "" || unknown.Pid != 0 || unknown.Reason != fallback {
		t.Fatalf("a process snapshot cannot prove who sent SIGKILL: %+v", unknown)
	}
}

func TestGuardStartupBeforeFirstPulseDoesNotRaiseHeartbeatTamper(t *testing.T) {
	s, address := fixture(t)
	s.PulseStaleTimeout = time.Second
	s.WatchTickInterval = 20 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	exited := make(chan error, 1)
	result := make(chan error, 1)
	go func() {
		_, _, _, _, err := s.watchChild(ctx, address, os.Getpid(), exited, 0)
		result <- err
	}()
	ready := false
	for attempt := 0; attempt < 100; attempt++ {
		conn, err := dialGuardPipe(ctx, address)
		if err == nil {
			_ = conn.Close() // Listener is ready; this is deliberately not a valid pulse.
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("guard listener did not start")
	}
	// The ordinary 500 ms warning threshold has elapsed, but the child has
	// never pulsed. Boot-time initialization must not look like a broken pulse.
	time.Sleep(620 * time.Millisecond)
	events, err := s.Audit.Events()
	if err != nil || len(events) != 0 {
		t.Fatalf("boot before first pulse raised a tamper event: %v %v", events, err)
	}
	if err := PulseWithStatus(ctx, address, true); err != nil {
		t.Fatalf("guard did not accept first delayed pulse: %v", err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("watch did not stop after cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out stopping guard watch")
	}
	events, err = s.Audit.Events()
	if err != nil || len(events) != 0 {
		t.Fatalf("delayed healthy startup left a false tamper event: %v %v", events, err)
	}
}

func TestGuardStartupWithoutAnyPulseStillRestartsHungChild(t *testing.T) {
	s, address := fixture(t)
	s.PulseStaleTimeout = 120 * time.Millisecond
	s.WatchTickInterval = 20 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	exited := make(chan error, 1)
	reason := make(chan string, 1)
	go func() {
		_, value, _, _, _ := s.watchChild(ctx, address, os.Getpid(), exited, 0)
		reason <- value
	}()
	select {
	case value := <-reason:
		if value != "agent_unresponsive_restart" {
			t.Fatalf("missing hard startup watchdog: %q", value)
		}
	case <-time.After(time.Second):
		t.Fatal("hard startup watchdog did not fire")
	}
	events, err := s.Audit.Events()
	if err != nil || len(events) != 0 {
		t.Fatalf("no-pulse startup created a false heartbeat interruption warning: %v %v", events, err)
	}
}

func TestGuardInterruptedEstablishedPulseRaisesHeartbeatTamper(t *testing.T) {
	s, address := fixture(t)
	s.PulseStaleTimeout = time.Second
	s.WatchTickInterval = 20 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	exited := make(chan error, 1)
	result := make(chan string, 1)
	go func() {
		_, reason, _, _, _ := s.watchChild(ctx, address, os.Getpid(), exited, 0)
		result <- reason
	}()
	ready := false
	for attempt := 0; attempt < 100; attempt++ {
		if PulseWithStatus(ctx, address, true) == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("guard listener did not accept initial pulse")
	}
	select {
	case reason := <-result:
		if reason != "agent_unresponsive_restart" {
			t.Fatalf("unexpected established-pulse timeout reason: %q", reason)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("established heartbeat interruption did not trigger watchdog")
	}
	events, err := s.Audit.Events()
	if err != nil || len(events) != 1 || events[0].EventType != "tamper_detected" || events[0].Detail["signalOrAction"] != "heartbeat_stale" {
		t.Fatalf("established heartbeat interruption lost its tamper warning: %v %v", events, err)
	}
}

func TestGuardDetectsUnresponsiveAgentAndTriggersForcedRestart(t *testing.T) {
	s, address := fixture(t)
	s.PulseStaleTimeout = 120 * time.Millisecond
	s.WatchTickInterval = 20 * time.Millisecond
	exited := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type outcome struct {
		approved    bool
		reason      string
		childExited bool
		err         error
	}
	result := make(chan outcome, 1)
	go func() {
		a, r, ce, _, e := s.watchChild(ctx, address, os.Getpid(), exited, 0)
		result <- outcome{a, r, ce, e}
	}()
	// Send one initial pulse then freeze (stop pulsing) to simulate a hung/suspended agent.
	pulsed := false
	for attempt := 0; attempt < 50; attempt++ {
		if PulseWithStatus(ctx, address, true) == nil {
			pulsed = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !pulsed {
		t.Fatal("guard listener did not accept initial pulse")
	}
	select {
	case observed := <-result:
		if observed.err != nil || observed.approved || observed.childExited || observed.reason != "agent_unresponsive_restart" {
			t.Fatalf("expected unresponsive forced-restart trigger, got: %+v", observed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for unresponsive agent restart trigger")
	}
}

func TestGuardDetectsProlongedOfflineAndTriggersHostRestart(t *testing.T) {
	s, address := fixture(t)
	s.PulseStaleTimeout = 2 * time.Second
	s.OfflineRestartTimeout = 150 * time.Millisecond
	s.WatchTickInterval = 20 * time.Millisecond
	exited := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type outcome struct {
		approved      bool
		reason        string
		childExited   bool
		connectedOnce bool
		err           error
	}
	result := make(chan outcome, 1)
	go func() {
		a, r, ce, co, e := s.watchChild(ctx, address, os.Getpid(), exited, s.OfflineRestartTimeout)
		result <- outcome{a, r, ce, co, e}
	}()
	// First report connected=true so connectedOnce is recorded, then drop to connected=false continuously.
	ready := false
	for attempt := 0; attempt < 50; attempt++ {
		if PulseWithStatus(ctx, address, true) == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("guard listener did not accept connected pulse")
	}
	stopPulsing := make(chan struct{})
	defer close(stopPulsing)
	go func() {
		ticker := time.NewTicker(30 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopPulsing:
				return
			case <-ticker.C:
				_ = PulseWithStatus(ctx, address, false)
			}
		}
	}()
	select {
	case observed := <-result:
		if observed.err != nil || observed.approved || observed.childExited || !observed.connectedOnce || observed.reason != "offline_watchdog_restart" {
			t.Fatalf("expected prolonged offline restart trigger, got: %+v", observed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for prolonged offline restart trigger")
	}
}
