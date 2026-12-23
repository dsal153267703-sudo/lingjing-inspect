// Package joboutbox persists completed Agent job payloads locally with SHA-256
// integrity digests until the manager confirms durable commit via job_ack.
// A transient network disconnect or manager restart never drops a completed scan.
package joboutbox

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	MaxEntries = 64
	// Match the manager's 32 MiB SBOM frame budget. JSON/base64 expands a
	// maximum-size result to roughly 43 MiB, so the total cap must be larger.
	MaxEntryBytes = 32 << 20
	MaxTotalBytes = 128 << 20
)

var safeIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$`)

// Entry is one completed task result awaiting manager job_ack confirmation.
type Entry struct {
	ReqID       string `json:"reqId"`
	JobKind     string `json:"jobKind"` // "sbom" | "probe"
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	DataB64     string `json:"dataB64,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	CompletedAt int64  `json:"completedAt"`
}

// Data decodes and verifies the stored payload bytes against the recorded SHA-256 digest.
func (e Entry) Data() ([]byte, error) {
	if !e.OK {
		if e.DataB64 != "" || e.SHA256 != "" {
			return nil, errors.New("failed outbox result unexpectedly contains payload")
		}
		return nil, nil
	}
	if len(e.SHA256) != 64 {
		return nil, errors.New("successful outbox result is missing SHA-256")
	}
	raw, err := base64.StdEncoding.DecodeString(e.DataB64)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxEntryBytes {
		return nil, errors.New("outbox payload exceeds manager stream limit")
	}
	sum := sha256.Sum256(raw)
	actual := hex.EncodeToString(sum[:])
	if actual != e.SHA256 {
		return nil, errors.New("outbox payload SHA-256 mismatch")
	}
	return raw, nil
}

// Store is a concurrency-safe, disk-backed outbox for zero-error job result delivery.
type Store struct {
	dir      string
	mu       sync.Mutex
	inFlight map[string]struct{}
	syncDir  func(string) error
}

var ErrCapacity = errors.New("job outbox is full; unacknowledged results must not be evicted")

// Open initializes the outbox directory with owner-only permissions.
func Open(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("outbox directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	if err := syncOutboxDirectory(filepath.Dir(dir)); err != nil {
		return nil, fmt.Errorf("cannot durably create outbox directory: %w", err)
	}
	store := &Store{
		dir:      dir,
		inFlight: make(map[string]struct{}),
		syncDir:  syncOutboxDirectory,
	}
	if _, err := store.Pending(); err != nil {
		return nil, fmt.Errorf("existing job outbox cannot be replayed: %w", err)
	}
	return store, nil
}

// TryBegin marks reqID as currently executing locally. Returns false if the
// exact reqID is already running (deduplicating manager reconnect re-dispatches).
func (s *Store) TryBegin(reqID string) bool {
	if !safeIDRe.MatchString(reqID) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.inFlight[reqID]; exists {
		return false
	}
	s.inFlight[reqID] = struct{}{}
	return true
}

// End clears the in-flight marker for reqID once execution finishes.
func (s *Store) End(reqID string) {
	s.mu.Lock()
	delete(s.inFlight, reqID)
	s.mu.Unlock()
}

func (s *Store) entryPath(reqID string) (string, error) {
	if !safeIDRe.MatchString(reqID) {
		return "", errors.New("invalid reqId")
	}
	// Hash reqID for safe cross-platform filenames (Windows forbids ':' in filenames).
	h := sha256.Sum256([]byte(reqID))
	return filepath.Join(s.dir, hex.EncodeToString(h[:16])+".json"), nil
}

// Put atomically writes a completed job result to disk before transmission.
func (s *Store) Put(reqID, jobKind string, ok bool, data []byte, errMsg string) (Entry, error) {
	if !safeIDRe.MatchString(reqID) {
		return Entry{}, errors.New("invalid reqId")
	}
	if jobKind != "sbom" && jobKind != "probe" {
		return Entry{}, errors.New("invalid jobKind")
	}
	if len(data) > MaxEntryBytes {
		return Entry{}, errors.New("outbox entry exceeds size budget")
	}
	entry := Entry{
		ReqID:       reqID,
		JobKind:     jobKind,
		OK:          ok,
		CompletedAt: time.Now().UnixMilli(),
	}
	if ok {
		sum := sha256.Sum256(data)
		entry.SHA256 = hex.EncodeToString(sum[:])
		entry.DataB64 = base64.StdEncoding.EncodeToString(data)
	} else {
		if len(errMsg) > 2048 {
			errMsg = errMsg[:2048]
		}
		entry.Error = errMsg
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return Entry{}, err
	}
	path, err := s.entryPath(reqID)
	if err != nil {
		return Entry{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, err := readEntryFile(path); err == nil {
		if existing.ReqID != reqID || existing.JobKind != jobKind || existing.OK != ok ||
			existing.SHA256 != entry.SHA256 || existing.Error != entry.Error {
			return Entry{}, errors.New("conflicting result for an existing reqId")
		}
		if _, err := existing.Data(); err != nil {
			return Entry{}, err
		}
		if err := s.syncDir(s.dir); err != nil {
			return Entry{}, fmt.Errorf("existing outbox publication is not durably confirmed: %w", err)
		}
		return existing, nil
	} else if !os.IsNotExist(err) {
		return Entry{}, fmt.Errorf("unreadable existing outbox result: %w", err)
	}
	if err := s.checkCapacityLocked(len(raw)); err != nil {
		return Entry{}, err
	}

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return Entry{}, err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return Entry{}, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return Entry{}, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return Entry{}, err
	}
	// A hard link publishes the fsync'd temporary file without ever replacing a
	// previously acknowledged or concurrently written result. Rename would
	// overwrite an existing path on Unix, violating reqId idempotency.
	if err := os.Link(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return Entry{}, err
	}
	if err := s.syncDir(s.dir); err != nil {
		// The entry may already exist. Return an error rather than claiming a
		// durable result; Get/Pending will safely replay the published copy.
		return Entry{}, fmt.Errorf("outbox result publication is not durably confirmed: %w", err)
	}
	if err := os.Remove(tmp); err != nil {
		return Entry{}, fmt.Errorf("outbox temporary cleanup failed: %w", err)
	}
	if err := s.syncDir(s.dir); err != nil {
		return Entry{}, fmt.Errorf("outbox cleanup is not durably confirmed: %w", err)
	}
	return entry, nil
}

// Get loads a persisted un-acknowledged job result if present.
func (s *Store) Get(reqID string) (Entry, bool, error) {
	path, err := s.entryPath(reqID)
	if err != nil {
		return Entry{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A damaged sibling entry means the local replay set is no longer trustworthy.
	// Do not treat this reqId as absent and re-execute while another result is lost.
	if _, err := s.listLocked(); err != nil {
		return Entry{}, false, fmt.Errorf("job outbox cannot be replayed: %w", err)
	}
	entry, err := readEntryFile(path)
	if os.IsNotExist(err) {
		return Entry{}, false, nil
	}
	if err != nil {
		return Entry{}, false, err
	}
	if entry.ReqID != reqID {
		return Entry{}, false, errors.New("outbox filename and reqId disagree")
	}
	if err := s.syncDir(s.dir); err != nil {
		return Entry{}, false, fmt.Errorf("outbox result publication is not durably confirmed: %w", err)
	}
	return entry, true, nil
}

// Ack removes a completed job result after verified manager confirmation.
// It retains the bool API for existing callers; AckWithError provides the
// precise operator-action reason for rejected or not-durably-confirmed ACKs.
func (s *Store) Ack(reqID, sha256Hex, status string) bool {
	ok, _ := s.AckWithError(reqID, sha256Hex, status)
	return ok
}

func (s *Store) AckWithError(reqID, sha256Hex, status string) (bool, error) {
	path, err := s.entryPath(reqID)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, err := readEntryFile(path)
	if err != nil {
		return false, err
	}
	if entry.ReqID != reqID {
		return false, errors.New("outbox ACK reqId does not match saved result")
	}
	// Only a durable manager acceptance (or an idempotent duplicate of it) may
	// remove an outbox entry. A rejected or malformed ACK must remain retryable.
	if status != "accepted" && status != "duplicate" {
		return false, fmt.Errorf("manager did not accept job result (status=%s); operator must reconcile the server job and retry without deleting local evidence", status)
	}
	if entry.OK {
		if sha256Hex == "" || entry.SHA256 == "" || entry.SHA256 != sha256Hex {
			return false, errors.New("outbox ACK SHA-256 does not match saved result")
		}
		if _, err := entry.Data(); err != nil {
			return false, err
		}
	} else if sha256Hex != "" {
		return false, errors.New("failed outbox result must be acknowledged with an empty SHA-256")
	}
	if err := os.Remove(path); err != nil {
		return false, err
	}
	if err := s.syncDir(s.dir); err != nil {
		return false, fmt.Errorf("outbox ACK removal is not durably confirmed: %w", err)
	}
	return true, nil
}

// Pending returns all persisted un-acknowledged results ordered oldest-first.
func (s *Store) Pending() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.listLocked()
	if err != nil {
		return nil, err
	}
	if err := s.syncDir(s.dir); err != nil {
		return nil, fmt.Errorf("outbox replay set is not durably confirmed: %w", err)
	}
	return entries, nil
}

func (s *Store) listLocked() ([]Entry, error) {
	dirEntries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(dirEntries))
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		entry, err := readEntryFile(filepath.Join(s.dir, de.Name()))
		if err != nil {
			return nil, err
		}
		path, err := s.entryPath(entry.ReqID)
		if err != nil || filepath.Base(path) != de.Name() {
			return nil, errors.New("outbox filename and reqId disagree")
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CompletedAt != out[j].CompletedAt {
			return out[i].CompletedAt < out[j].CompletedAt
		}
		return out[i].ReqID < out[j].ReqID
	})
	return out, nil
}

func (s *Store) checkCapacityLocked(incomingBytes int) error {
	dirEntries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	count := 0
	var total int64
	for _, de := range dirEntries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".json") {
			continue
		}
		info, err := de.Info()
		if err != nil {
			return err
		}
		entry, err := readEntryFile(filepath.Join(s.dir, de.Name()))
		if err != nil {
			return err
		}
		expected, err := s.entryPath(entry.ReqID)
		if err != nil || filepath.Base(expected) != de.Name() {
			return errors.New("outbox filename and reqId disagree")
		}
		count++
		total += info.Size()
	}
	if count >= MaxEntries || total+int64(incomingBytes) > MaxTotalBytes {
		return ErrCapacity
	}
	return nil
}

func readEntryFile(path string) (Entry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Entry{}, err
	}
	var entry Entry
	if err := json.Unmarshal(raw, &entry); err != nil {
		return Entry{}, err
	}
	if !safeIDRe.MatchString(entry.ReqID) || (entry.JobKind != "sbom" && entry.JobKind != "probe") || entry.CompletedAt <= 0 {
		return Entry{}, errors.New("invalid outbox entry metadata")
	}
	if _, err := entry.Data(); err != nil {
		return Entry{}, err
	}
	return entry, nil
}
