package auditlog

import (
	"bytes"
	"encoding/json"
	"fmt"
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

func TestAppendRejectsDetailsThatCannotBeSafelyReplayed(t *testing.T) {
	_, _, log := fixture(t)
	for name, detail := range map[string]map[string]any{
		"decimal":              {"ratio": 1.5},
		"unsafe integer":       {"count": int64(9007199254740992)},
		"reserved sequence":    {"walSequence": 1},
		"reserved signature":   {"walSignature": "x"},
		"reserved predecessor": {"walPrevious": "x"},
		"reserved source":      {"reportSource": "x"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := log.Append("host_shutdown", detail, time.Now()); err == nil {
				t.Fatal("unsyncable signed detail was accepted")
			}
		})
	}
	snapshot, err := log.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if snapshot.Count() != 0 {
		t.Fatal("rejected detail mutated the WAL")
	}
}

// Measures durable append cost, including a complete SHA-256 read of the WAL
// and the authenticated checkpoint, at two realistic queue sizes.
func BenchmarkAuditAppendGrowth(b *testing.B) {
	for _, count := range []int{1000, 2000} {
		b.Run(fmt.Sprintf("events_%d", count), func(b *testing.B) {
			for run := 0; run < b.N; run++ {
				path := filepath.Join(b.TempDir(), "audit.wal")
				log, err := Open(path, "node-1", bytes.Repeat([]byte{0x2a}, 32))
				if err != nil {
					b.Fatal(err)
				}
				for index := 0; index < count; index++ {
					if _, err := log.Append("host_shutdown", map[string]any{"index": index}, time.UnixMilli(1700000000000+int64(index))); err != nil {
						b.Fatal(err)
					}
				}
				if err := log.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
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

func TestCachedAppendRejectsSameLengthTamperAndHeadEdit(t *testing.T) {
	path, _, log := fixture(t)
	for index := 0; index < 2; index++ {
		if _, err := log.Append("host_shutdown", map[string]any{"source": "fixture"}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(original, []byte("fixture"), []byte("altered"), 1)
	if bytes.Equal(original, tampered) || len(original) != len(tampered) {
		t.Fatal("same-length tamper fixture failed")
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append("host_shutdown", map[string]any{}, time.Now()); err == nil {
		t.Fatal("cached append accepted same-length WAL tamper")
	}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	headPath := path + ".head"
	head, err := os.ReadFile(headPath)
	if err != nil {
		t.Fatal(err)
	}
	tamperedHead := bytes.Replace(head, []byte(`"seq":2`), []byte(`"seq":1`), 1)
	if bytes.Equal(head, tamperedHead) {
		t.Fatal("checkpoint tamper fixture failed")
	}
	if err := os.WriteFile(headPath, tamperedHead, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Append("host_shutdown", map[string]any{}, time.Now()); err == nil {
		t.Fatal("cached append accepted checkpoint tamper")
	}
}

func TestCachedAppendAcceptsInterleavedIndependentWriters(t *testing.T) {
	path, key, first := fixture(t)
	second, err := Open(path, "node-1", key)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	var previous string
	for index := 0; index < 20; index++ {
		writer := first
		if index%2 != 0 {
			writer = second
		}
		event, err := writer.Append("host_shutdown", map[string]any{"index": index}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if event.Sequence != uint64(index+1) || event.Previous != previous {
			t.Fatalf("interleaved writer lost chain at %d: %+v", index, event)
		}
		previous = event.Signature
	}
	verified, err := Open(path, "node-1", key)
	if err != nil {
		t.Fatal(err)
	}
	defer verified.Close()
	snapshot, err := verified.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if snapshot.Count() != 20 || snapshot.Signature() != previous {
		t.Fatal("interleaved WAL failed independent full-chain validation")
	}
}

func TestVerifiedWALDescriptorRejectsPathReplacement(t *testing.T) {
	path, _, log := fixture(t)
	if _, err := log.Append("host_shutdown", map[string]any{"source": "fixture"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	verified, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer verified.Close()
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	otherPath := path + ".other"
	if err := os.WriteFile(otherPath, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	other, err := os.Open(otherPath)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := log.ensureCurrentWALFile(other); err == nil {
		t.Fatal("different inode with identical signed bytes accepted as active WAL")
	}
	if err := os.Rename(path, path+".displaced"); err != nil {
		// Some Windows filesystems disallow replacing an open file. In that case
		// the kernel itself blocks this race; the other-inode rejection above
		// remains mandatory on every platform.
		t.Logf("filesystem blocked open-file path replacement: %v", err)
		return
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := log.ensureCurrentWALFile(verified); err == nil {
		t.Fatal("validated descriptor accepted a replacement WAL path")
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
