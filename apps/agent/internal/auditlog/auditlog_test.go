package auditlog

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixture(t *testing.T) (string, []byte, *Log) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.wal")
	key := bytes.Repeat([]byte{0x2a}, 32)
	log, err := Open(path, "node-1", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	return path, key, log
}

func TestAppendReopenAndProtocolProjection(t *testing.T) {
	path, key, log := fixture(t)
	first, err := log.Append("host_shutdown", map[string]any{"source": "fixture", "count": 1}, time.UnixMilli(123))
	if err != nil {
		t.Fatal(err)
	}
	second, err := log.Append("offline_exit_reported", map[string]any{"challenge": "A7K9P2"}, time.UnixMilli(124))
	if err != nil {
		t.Fatal(err)
	}
	if first.EventID == second.EventID || first.Signature == second.Signature {
		t.Fatal("records not unique or chained")
	}
	if first.Sequence != 1 || first.Previous != "" || second.Sequence != 2 || second.Previous != first.Signature {
		t.Fatalf("append return lost WAL chain metadata: first=%+v second=%+v", first, second)
	}
	pending, err := log.Pending(1024)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending=%v err=%v", pending, err)
	}
	marshaled, err := json.Marshal(pending[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"eventId"`, `"eventType"`, `"occurredAt"`, `"detail"`, `"signature"`} {
		if !bytes.Contains(marshaled, []byte(field)) {
			t.Fatalf("missing %s", field)
		}
	}
	if bytes.Contains(marshaled, []byte(`"seq"`)) || bytes.Contains(marshaled, []byte(`"agentId"`)) ||
		bytes.Contains(marshaled, []byte(`"Sequence"`)) || bytes.Contains(marshaled, []byte(`"Previous"`)) {
		t.Fatal("internal chain fields leaked to hello")
	}
	if err = log.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, "node-1", key)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err := reopened.Events()
	if err != nil || len(got) != 2 || got[1].Signature != second.Signature {
		t.Fatalf("got=%v err=%v", got, err)
	}
	if _, err = reopened.Append("guard_detected_kill", map[string]any{"signal": "fixture"}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestTamperTruncateAndWrongIdentityFailClosed(t *testing.T) {
	path, key, log := fixture(t)
	if _, err := log.Append("host_shutdown", map[string]any{"source": "fixture"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, "other-node", key); err == nil {
		t.Fatal("identity mismatch accepted")
	}
	wrong := bytes.Repeat([]byte{0x3b}, 32)
	if _, err := Open(path, "node-1", wrong); err == nil {
		t.Fatal("wrong key accepted")
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(original, []byte("fixture"), []byte("modified"), 1)
	if bytes.Equal(original, tampered) {
		t.Fatal("fixture substitution failed")
	}
	if err = os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = log.Pending(1024); err == nil {
		t.Fatal("tampered WAL accepted")
	}
	if _, err = log.Append("host_shutdown", map[string]any{}, time.Now()); err == nil {
		t.Fatal("appended after tamper")
	}
	if _, err = Open(path, "node-1", key); err == nil {
		t.Fatal("reopened tampered WAL")
	}
	if err = os.WriteFile(path, original[:len(original)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(path, "node-1", key); err == nil {
		t.Fatal("truncated WAL accepted")
	}
}

func TestCompleteTailDeletionAndCheckpointEditAreDetected(t *testing.T) {
	path, key, log := fixture(t)
	for n := 0; n < 2; n++ {
		if _, err := log.Append("host_shutdown", map[string]any{"source": "fixture"}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cut := bytes.IndexByte(original, '\n') + 1
	if cut == 0 || cut == len(original) {
		t.Fatal("bad two-record fixture")
	}
	if err = os.WriteFile(path, original[:cut], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(path, "node-1", key); err == nil {
		t.Fatal("complete tail deletion not detected")
	}
	if err = os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	head := path + ".head"
	checkpoint, err := os.ReadFile(head)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(checkpoint, []byte(`"seq":2`), []byte(`"seq":1`), 1)
	if bytes.Equal(checkpoint, tampered) {
		t.Fatal("checkpoint fixture substitution failed")
	}
	if err = os.WriteFile(head, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = log.Events(); err == nil {
		t.Fatal("checkpoint edit not detected")
	}
}

func TestValidationAndConcurrentWriters(t *testing.T) {
	path, key, left := fixture(t)
	right, err := Open(path, "node-1", key)
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()
	for _, detail := range []map[string]any{nil, {"nested": map[string]any{"x": "y"}}, {"token": "x"}} {
		if _, err := left.Append("host_shutdown", detail, time.Now()); err == nil {
			t.Fatalf("accepted invalid detail %v", detail)
		}
	}
	if _, err := left.Append("unknown", map[string]any{}, time.Now()); err == nil {
		t.Fatal("unknown event accepted")
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var problems []error
	for i := 0; i < 2; i++ {
		w := left
		if i == 1 {
			w = right
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 15; n++ {
				if _, err := w.Append("host_shutdown", map[string]any{"source": "fixture"}, time.Now()); err != nil {
					mu.Lock()
					problems = append(problems, err)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if len(problems) > 0 {
		t.Fatalf("concurrent append errors: %v", problems)
	}
	events, err := left.Events()
	if err != nil || len(events) != 30 {
		t.Fatalf("events=%d err=%v", len(events), err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), "\n") != 30 {
		t.Fatal("non-atomic WAL append")
	}
}
