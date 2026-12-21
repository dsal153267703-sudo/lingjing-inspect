package exitauth

import (
	"bytes"
	"errors"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
)

func testLog(t *testing.T) (string, []byte, *auditlog.Log) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.wal")
	secret := bytes.Repeat([]byte{0x63}, 32)
	log, err := auditlog.Open(path, "node-1", secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	return path, secret, log
}

func TestOfflineCodeGoldenVector(t *testing.T) {
	secret := bytes.Repeat([]byte{0x63}, 32)
	code, err := OfflineCode(secret, "node-1", "A7K9P2", 123456)
	if err != nil || code != "34221287" {
		t.Fatalf("code=%q err=%v", code, err)
	}
	if _, err = OfflineCode(secret, "node-1", "a7k9p2", 123456); err == nil {
		t.Fatal("lowercase challenge accepted")
	}
}

func TestOfflineChallengeAndWindowSkew(t *testing.T) {
	_, secret, log := testLog(t)
	v, err := NewOfflineVerifier("node-1", secret, log)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var firstChallenge string
	for _, offset := range []int64{-1, 0, 1} {
		challenge, err := v.Challenge()
		if err != nil {
			t.Fatal(err)
		}
		if firstChallenge == "" {
			firstChallenge = challenge
		}
		if !regexp.MustCompile(`^[A-Z0-9]{6}$`).MatchString(challenge) {
			t.Fatalf("challenge=%q", challenge)
		}
		code, err := OfflineCode(secret, "node-1", challenge, Window(now)+offset)
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`^[0-9]{8}$`).MatchString(code) {
			t.Fatalf("code format=%q", code)
		}
		if err = VerifyPermit(secret, ExitPermit{}, "node-1", now); err == nil {
			t.Fatal("zero permit accepted")
		}
		permit, err := v.VerifyOffline(challenge, code, now)
		if err != nil {
			t.Fatalf("offset %d rejected: %v", offset, err)
		}
		if err = VerifyPermit(secret, permit, "node-1", now); err != nil {
			t.Fatalf("offset %d produced invalid permit: %v", offset, err)
		}
		if _, err = v.VerifyOffline(challenge, code, now); !errors.Is(err, ErrReplay) {
			t.Fatalf("used challenge replay: %v", err)
		}
	}
	logs, err := log.Events()
	if err != nil || len(logs) != 3 || logs[0].EventType != "offline_exit_reported" || logs[0].Detail["challenge"] != firstChallenge {
		t.Fatalf("audit=%v err=%v", logs, err)
	}
	v2, err := NewOfflineVerifier("node-1", secret, log)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v2.VerifyOffline(firstChallenge, "12345678", now); !errors.Is(err, ErrReplay) {
		t.Fatalf("used challenge accepted after restart: %v", err)
	}
}

func TestFiveFailuresLockAndRecoverFromWAL(t *testing.T) {
	_, secret, log := testLog(t)
	v, err := NewOfflineVerifier("node-1", secret, log)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	challenge, err := v.Challenge()
	if err != nil {
		t.Fatal(err)
	}
	code, err := OfflineCode(secret, "node-1", challenge, Window(now))
	if err != nil {
		t.Fatal(err)
	}
	wrong := "00000000"
	if wrong == code {
		wrong = "99999999"
	}
	for n := 1; n <= 5; n++ {
		_, err = v.VerifyOffline(challenge, wrong, now)
		if n < 5 && !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("attempt %d: %v", n, err)
		}
		if n == 5 && !errors.Is(err, ErrLocked) {
			t.Fatalf("attempt %d: %v", n, err)
		}
	}
	if _, err = v.VerifyOffline(challenge, code, now); !errors.Is(err, ErrLocked) {
		t.Fatalf("correct after lock: %v", err)
	}
	v2, err := NewOfflineVerifier("node-1", secret, log)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v2.Challenge(); !errors.Is(err, ErrLocked) {
		t.Fatalf("lock not restored from WAL: %v", err)
	}
	events, err := log.Events()
	if err != nil || len(events) != 5 {
		t.Fatalf("events=%d err=%v", len(events), err)
	}
	for _, event := range events {
		if event.EventType != "exit_code_wrong" {
			t.Fatal("incorrect failure event")
		}
	}
}

func TestPermitBindingTamperExpiryAndDurableOneTimeUse(t *testing.T) {
	_, secret, log := testLog(t)
	now := time.Now()
	p, err := IssuePermit(secret, "node-1", "grant-1", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err = VerifyPermit(secret, p, "node-1", now); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []ExitPermit{
		{AgentID: "node-other", AuthID: p.AuthID, ExpiresAt: p.ExpiresAt, Nonce: p.Nonce, Signature: p.Signature},
		{AgentID: p.AgentID, AuthID: "other", ExpiresAt: p.ExpiresAt, Nonce: p.Nonce, Signature: p.Signature},
		{AgentID: p.AgentID, AuthID: p.AuthID, ExpiresAt: p.ExpiresAt + 1, Nonce: p.Nonce, Signature: p.Signature},
	} {
		if err = VerifyPermit(secret, bad, "node-1", now); err == nil {
			t.Fatalf("accepted tampered permit: %+v", bad)
		}
	}
	if err = VerifyPermit(secret, p, "node-1", now.Add(2*time.Minute)); err == nil {
		t.Fatal("expired permit accepted")
	}
	v, err := NewPermitVerifier("node-1", secret, log)
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Consume(p, now); err != nil {
		t.Fatal(err)
	}
	if err = v.Consume(p, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("permit replay: %v", err)
	}
	reopened, err := NewPermitVerifier("node-1", secret, log)
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.Consume(p, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("permit replay after reopen: %v", err)
	}
	events, err := log.Events()
	if err != nil || len(events) != 1 || events[0].Detail["permitNonce"] != p.Nonce {
		t.Fatalf("audit=%v err=%v", events, err)
	}
}

func TestConcurrentPermitConsumptionHasOneWinner(t *testing.T) {
	_, secret, log := testLog(t)
	now := time.Now()
	p, err := IssuePermit(secret, "node-1", "grant-2", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewPermitVerifier("node-1", secret, log)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 20)
	for n := 0; n < 20; n++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- v.Consume(p, now) }()
	}
	wg.Wait()
	close(results)
	winners := 0
	for result := range results {
		if result == nil {
			winners++
		} else if !errors.Is(result, ErrReplay) {
			t.Fatalf("unexpected error: %v", result)
		}
	}
	if winners != 1 {
		t.Fatalf("consumption winners=%d", winners)
	}
	events, err := log.Events()
	if err != nil || len(events) != 1 {
		t.Fatalf("audit events=%d err=%v", len(events), err)
	}
}

func TestGuardSessionGenerationIsSignedIntoOfflineAndFinalAuthorization(t *testing.T) {
	_, secret, log := testLog(t)
	const generation = "0123456789abcdef0123456789abcdef"
	now := time.Now()
	offline, err := NewOfflineVerifier("node-1", secret, log, "boot-1")
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := offline.Challenge()
	if err != nil {
		t.Fatal(err)
	}
	code, err := OfflineCode(secret, "node-1", challenge, Window(now))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := offline.VerifyOffline(challenge, code, now, "NOT-HEX"); err == nil {
		t.Fatal("invalid manager session generation was accepted")
	}
	permit, err := offline.VerifyOffline(challenge, code, now, generation)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewPermitVerifier("node-1", secret, log, "boot-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.Consume(permit, now, generation); err != nil {
		t.Fatal(err)
	}
	events, err := log.Events()
	if err != nil || len(events) != 2 {
		t.Fatalf("Guard exit chain missing: %v, %v", events, err)
	}
	for _, event := range events {
		if event.Detail["guardSessionNonce"] != generation || event.Detail["bootId"] != "boot-1" || event.Detail["permitNonce"] != permit.Nonce {
			t.Fatalf("Guard exit event is not generation/boot/permit bound: %+v", event)
		}
	}
}
