package joboutbox

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestOutboxAcceptsMaximumManagerSBOMResult(t *testing.T) {
	if MaxEntryBytes != 32<<20 {
		t.Fatalf("outbox single-result limit %d no longer matches manager SBOM limit", MaxEntryBytes)
	}
	box, err := Open(filepath.Join(t.TempDir(), "outbox"))
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{'S'}, MaxEntryBytes)
	entry, err := box.Put("maximum-manager-sbom", "sbom", true, payload, "")
	if err != nil {
		t.Fatalf("manager-accepted 32 MiB SBOM could not be persisted: %v", err)
	}
	if entry.SHA256 == "" || len(pendingOrFatal(t, box)) != 1 {
		t.Fatal("maximum-size SBOM was not replayable")
	}
	if !box.Ack(entry.ReqID, entry.SHA256, "accepted") {
		t.Fatal("maximum-size SBOM was not durably acknowledged")
	}
}

func TestOutboxDirectorySyncFailureDoesNotPretendPublicationSucceeded(t *testing.T) {
	box, err := Open(filepath.Join(t.TempDir(), "outbox"))
	if err != nil {
		t.Fatal(err)
	}
	forbidSync := true
	box.syncDir = func(string) error {
		if forbidSync {
			return errors.New("injected directory fsync failure")
		}
		return nil
	}
	if _, err := box.Put("sync-fail", "probe", true, []byte("evidence"), ""); err == nil {
		t.Fatal("publication falsely succeeded without directory sync")
	}
	if _, ok, err := box.Get("sync-fail"); err == nil || ok {
		t.Fatal("unconfirmed result was offered for delivery")
	}
	forbidSync = false
	entry, ok, err := box.Get("sync-fail")
	if err != nil || !ok || entry.ReqID != "sync-fail" {
		t.Fatalf("published evidence was not recoverable after storage resumed: %+v, %v", entry, err)
	}
	if _, err := box.Put("sync-fail", "probe", true, []byte("evidence"), ""); err != nil {
		t.Fatalf("idempotent replay failed after fsync recovery: %v", err)
	}
}

func TestOutboxAckDirectorySyncFailureIsReportedAndRejectedAckRetainsEvidence(t *testing.T) {
	box, err := Open(filepath.Join(t.TempDir(), "outbox"))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := box.Put("ack-fail", "probe", true, []byte("evidence"), "")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := box.AckWithError(entry.ReqID, entry.SHA256, "rejected"); ok || err == nil {
		t.Fatal("rejected manager ACK was not explained to the operator")
	}
	if _, ok, err := box.Get(entry.ReqID); err != nil || !ok {
		t.Fatal("rejected ACK removed the unconfirmed evidence")
	}
	box.syncDir = func(string) error { return errors.New("injected ACK unlink fsync failure") }
	if ok, err := box.AckWithError(entry.ReqID, entry.SHA256, "accepted"); ok || err == nil {
		t.Fatal("ACK unlink was falsely reported durable")
	}
	box.syncDir = syncOutboxDirectory
	if entries := pendingOrFatal(t, box); len(entries) != 0 {
		t.Fatalf("accepted ACK did not remove result before fsync fault: %+v", entries)
	}
}

func pendingOrFatal(t *testing.T, box *Store) []Entry {
	t.Helper()
	entries, err := box.Pending()
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestOutboxPutReloadAndVerifiedAck(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	box, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	payload := []byte(`{"probe":"software_inventory_search","zeroDowntime":true}`)
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])

	entry, err := box.Put("req-100", "probe", true, payload, "")
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if entry.SHA256 != wantHash {
		t.Fatalf("expected sha256 %s, got %s", wantHash, entry.SHA256)
	}

	// Re-open from disk to verify crash-safe durability
	box2, err := Open(dir)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	pending := pendingOrFatal(t, box2)
	if len(pending) != 1 || pending[0].ReqID != "req-100" || pending[0].SHA256 != wantHash {
		t.Fatalf("unexpected pending entries after reload: %+v", pending)
	}

	// Mismatched SHA-256 on accepted MUST NOT delete the cached result
	if box2.Ack("req-100", "0000000000000000000000000000000000000000000000000000000000000000", "accepted") {
		t.Fatalf("expected mismatched sha256 ack to be rejected")
	}
	if len(pendingOrFatal(t, box2)) != 1 {
		t.Fatalf("entry must remain pending after mismatched ack")
	}

	// Matching SHA-256 on accepted clears the entry from memory and disk
	if !box2.Ack("req-100", wantHash, "accepted") {
		t.Fatalf("expected matching sha256 ack to succeed")
	}
	if len(pendingOrFatal(t, box2)) != 0 {
		t.Fatalf("expected empty outbox after verified ack")
	}
	box3, err := Open(dir)
	if err != nil {
		t.Fatalf("re-Open after ack: %v", err)
	}
	if len(pendingOrFatal(t, box3)) != 0 {
		t.Fatalf("expected zero persisted entries after ack, got %d", len(pendingOrFatal(t, box3)))
	}
}

func TestOutboxInFlightDedup(t *testing.T) {
	box, err := Open(filepath.Join(t.TempDir(), "outbox"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if !box.TryBegin("req-dup") {
		t.Fatalf("first TryBegin must succeed")
	}
	if box.TryBegin("req-dup") {
		t.Fatalf("concurrent duplicate TryBegin must return false")
	}
	box.End("req-dup")
	if !box.TryBegin("req-dup") {
		t.Fatalf("TryBegin after End must succeed")
	}
}

func TestOutboxAckRejectsMissingDigestAndNonAcceptedStatus(t *testing.T) {
	box, err := Open(filepath.Join(t.TempDir(), "outbox"))
	if err != nil {
		t.Fatal(err)
	}
	entry, err := box.Put("req-safe", "probe", true, []byte(`{"result":"fixture"}`), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, ack := range []struct {
		sha256 string
		status string
	}{
		{"", "accepted"},
		{entry.SHA256, "rejected"},
		{entry.SHA256, "unexpected"},
	} {
		if box.Ack("req-safe", ack.sha256, ack.status) {
			t.Fatalf("removed unconfirmed result for status=%q digest=%q", ack.status, ack.sha256)
		}
		if _, ok, err := box.Get("req-safe"); err != nil || !ok {
			t.Fatal("outbox result disappeared after invalid ACK")
		}
	}
	if !box.Ack("req-safe", entry.SHA256, "duplicate") {
		t.Fatal("verified idempotent duplicate ACK should clear completed result")
	}

	failed, err := box.Put("req-failed", "probe", false, nil, "probe failed")
	if err != nil {
		t.Fatal(err)
	}
	if box.Ack(failed.ReqID, entry.SHA256, "accepted") {
		t.Fatal("failed job accepted with nonempty digest")
	}
	if !box.Ack(failed.ReqID, "", "accepted") {
		t.Fatal("failed job with empty digest should clear after accepted ACK")
	}
}

func TestOutboxCapacityNeverEvictsUnacknowledgedResults(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	box, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxEntries; i++ {
		id := fmt.Sprintf("req-cap-%d", i)
		if _, err := box.Put(id, "probe", true, []byte(`{"fixture":true}`), ""); err != nil {
			t.Fatalf("put #%d: %v", i, err)
		}
	}
	if _, err := box.Put("req-over-cap", "probe", true, []byte(`{"fixture":false}`), ""); !errors.Is(err, ErrCapacity) {
		t.Fatalf("expected explicit backpressure, got %v", err)
	}
	if got := len(pendingOrFatal(t, box)); got != MaxEntries {
		t.Fatalf("unacknowledged result was evicted: got %d, want %d", got, MaxEntries)
	}
	for i := 0; i < MaxEntries; i++ {
		if _, ok, err := box.Get(fmt.Sprintf("req-cap-%d", i)); err != nil || !ok {
			t.Fatalf("lost unacknowledged result #%d", i)
		}
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(pendingOrFatal(t, reopened)); got != MaxEntries {
		t.Fatalf("restart lost unacknowledged results: got %d, want %d", got, MaxEntries)
	}
}

func TestOutboxSameReqIDIsImmutableEvenAfterRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	box, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	original, err := box.Put("req-immutable", "probe", true, []byte("original"), "")
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if existing, err := reopened.Put("req-immutable", "probe", true, []byte("original"), ""); err != nil || existing.SHA256 != original.SHA256 {
		t.Fatalf("same result did not remain idempotent: %+v, %v", existing, err)
	}
	if _, err := reopened.Put("req-immutable", "probe", true, []byte("changed"), ""); err == nil {
		t.Fatal("conflicting replay overwrote an unacknowledged result")
	}
	got, ok, getErr := reopened.Get("req-immutable")
	if getErr != nil || !ok || got.SHA256 != original.SHA256 {
		t.Fatalf("original outbox result changed: %+v", got)
	}
}

func TestOutboxCorruptionStopsStartupAndReplayRatherThanSkipping(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	box, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := box.Put("req-corrupt", "probe", true, []byte("original"), ""); err != nil {
		t.Fatal(err)
	}
	path, err := box.entryPath("req-corrupt")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"reqId":"req-corrupt","jobKind":"probe","ok":true,"dataB64":"dGFtcGVyZWQ=","sha256":"0","completedAt":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("restarted Agent accepted corrupt unacknowledged result")
	}
	if _, ok, err := box.Get("req-corrupt"); err == nil || ok {
		t.Fatalf("corrupt cached result was treated as missing: ok=%v err=%v", ok, err)
	}
	if _, ok, err := box.Get("req-new-after-corruption"); err == nil || ok {
		t.Fatalf("new work was allowed despite a corrupt sibling result: ok=%v err=%v", ok, err)
	}
	if _, err := box.Pending(); err == nil {
		t.Fatal("corrupt entry was silently skipped by reconnect replay")
	}
	if _, err := box.Put("req-next", "probe", true, []byte("next"), ""); err == nil {
		t.Fatal("new job was accepted while an old result is corrupt")
	}
}
