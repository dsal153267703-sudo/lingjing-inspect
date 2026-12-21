package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/config"
)

func TestOverflowWALUsesAuthenticatedV2HelloWithoutTruncatingEvents(t *testing.T) {
	secret := bytes.Repeat([]byte{0x49}, 32)
	wal, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.wal"), "agent-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	for n := 1; n <= 1025; n++ {
		if _, err := wal.Append("host_shutdown", map[string]any{"action": fmt.Sprintf("fixture-%d", n)}, time.Now()); err != nil {
			t.Fatalf("append %d: %v", n, err)
		}
	}
	a := &agent{cfg: config.Config{AgentID: "agent-a", Version: "1"}, log: wal, secret: secret}
	hello, err := a.hello()
	if err != nil {
		t.Fatal(err)
	}
	if hello.SyncVersion != 2 || hello.WalTip == nil || hello.WalTip.Sequence != 1025 ||
		len(hello.PendingAudits) != 0 || hello.AuthProof == nil {
		t.Fatalf("overflow hello was not v2: version=%d tip=%v pending=%d", hello.SyncVersion, hello.WalTip, len(hello.PendingAudits))
	}
	snapshot, err := a.auditSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	last, err := snapshot.Batch(1024, 1, 1<<20)
	if err != nil || snapshot.Count() != 1025 || len(last) != 1 || last[0].Signature != hello.WalTip.Signature {
		t.Fatal("v2 replay source lost a WAL event")
	}
	proof := hello.AuthProof
	mac := hmac.New(sha256.New, secret)
	fmt.Fprintf(mac, "SENTINEL-HELLO-v2|%s|%s|%d|%s|%d|%s",
		hello.AgentID, hello.BootID, proof.TS, proof.Nonce, hello.WalTip.Sequence, hello.WalTip.Signature)
	if !hmac.Equal(mac.Sum(nil), mustHex(t, proof.Sig)) {
		t.Fatal("WAL tip was not bound to the v2 hello proof")
	}
}

func TestFirstEnrollmentKeepsLegacyHelloForSecretProvisioning(t *testing.T) {
	secret := bytes.Repeat([]byte{0x41}, 32)
	wal, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.wal"), "agent-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	a := &agent{cfg: config.Config{AgentID: "agent-a", Version: "1"}, log: wal}
	hello, err := a.hello()
	if err != nil {
		t.Fatal(err)
	}
	if hello.SyncVersion != 0 || hello.WalTip != nil || hello.AuthProof != nil || len(hello.PendingAudits) != 0 {
		t.Fatalf("first enrollment cannot use authenticated v2 before receiving secret: %+v", hello)
	}
}

type fixedHelloSnapshot struct{ events []auditlog.Event }

func (s fixedHelloSnapshot) Count() int        { return len(s.events) }
func (s fixedHelloSnapshot) Signature() string { return s.events[len(s.events)-1].Signature }
func (s fixedHelloSnapshot) Batch(after, maxEvents, maxBytes int) ([]auditlog.Event, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("zero budget was passed to WAL Batch")
	}
	var result []auditlog.Event
	used := 0
	for _, event := range s.events[after:min(after+maxEvents, len(s.events))] {
		encoded, err := json.Marshal(event)
		if err != nil {
			return nil, err
		}
		if used+len(encoded)+1 > maxBytes {
			break
		}
		result = append(result, event)
		used += len(encoded) + 1
	}
	return result, nil
}

func TestExactLegacyHelloByteBudgetSwitchesToV2WithoutZeroBudgetRead(t *testing.T) {
	first := auditlog.Event{EventID: "e1", EventType: "host_shutdown", OccurredAt: 1, Detail: map[string]any{"payload": ""}, Signature: strings.Repeat("a", 64)}
	base, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	first.Detail["payload"] = strings.Repeat("x", 7<<20-len(base)-1)
	encoded, err := json.Marshal(first)
	if err != nil || len(encoded)+1 != 7<<20 {
		t.Fatal("invalid exact-byte fixture")
	}
	second := auditlog.Event{EventID: "e2", EventType: "host_shutdown", OccurredAt: 2, Detail: map[string]any{}, Signature: strings.Repeat("b", 64)}
	audits, tip, err := pendingForHello(fixedHelloSnapshot{events: []auditlog.Event{first, second}})
	if err != nil || len(audits) != 0 || tip == nil || tip.Sequence != 2 || tip.Signature != second.Signature {
		t.Fatalf("legacy boundary must safely select v2: pending=%d tip=%v err=%v", len(audits), tip, err)
	}
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}
