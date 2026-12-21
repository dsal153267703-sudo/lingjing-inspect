// Package auditlog preserves device-originated audit events in an authenticated,
// append-only chain. No input from a WebSocket frame is executed or interpreted
// as a filesystem path. The caller owns the device-secret lifecycle.
package auditlog

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	maxWALBytes        = 256 << 20
	maxHelloAuditBytes = 7 << 20
	maxLineBytes       = 64 << 10
	maxDetailKeys      = 32
)

var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$`)

var eventKinds = map[string]bool{
	"abnormal_exit_attempt": true,
	"guard_detected_kill":   true,
	"abnormal_offline":      true,
	"exit_code_wrong":       true,
	"exit_authorized":       true,
	"offline_exit_reported": true,
	"host_shutdown":         true,
	"tamper_detected":       true,
}

// Event has exactly the fields accepted by the manager's hello.pendingAudits[]
// decoder. Signature authenticates the ledger sequence, predecessor and agent.
type Event struct {
	EventID    string         `json:"eventId"`
	EventType  string         `json:"eventType"`
	OccurredAt int64          `json:"occurredAt"`
	Detail     map[string]any `json:"detail"`
	Signature  string         `json:"signature"`
	// Append-only return metadata for a live alert. Neither field belongs in
	// the WAL event or the hello.pendingAudits[] protocol projection.
	Sequence uint64 `json:"-"`
	Previous string `json:"-"`
}

type signedFields struct {
	Sequence   uint64         `json:"seq"`
	Previous   string         `json:"prev"`
	AgentID    string         `json:"agentId"`
	EventID    string         `json:"eventId"`
	EventType  string         `json:"eventType"`
	OccurredAt int64          `json:"occurredAt"`
	Detail     map[string]any `json:"detail"`
}

type record struct {
	Sequence uint64 `json:"seq"`
	Previous string `json:"prev"`
	AgentID  string `json:"agentId"`
	Event    Event  `json:"event"`
}

// A separate authenticated tip detects deleting complete valid WAL lines.
// A manager-side anchor is still required to defeat rollback of both files.
type checkpoint struct {
	Sequence  uint64 `json:"seq"`
	Signature string `json:"signature"`
	MAC       string `json:"mac"`
}

// Log serializes reads and appends across both processes using an OS file lock.
// A corrupt or truncated record is never silently skipped or overwritten.
type Log struct {
	path    string
	agentID string
	key     []byte
	mu      sync.Mutex
	closed  bool
	tip     walTip
}

// A digest is only a fast-path for an already fully authenticated WAL. Every
// append still hashes every WAL byte, and any mismatch falls back to full
// record-by-record HMAC and checkpoint verification under the process lock.
type walTip struct {
	valid     bool
	size      int64
	count     int
	signature string
	digest    [sha256.Size]byte
}

func Open(path, agentID string, key []byte) (*Log, error) {
	if !validID.MatchString(agentID) || len(key) != 32 || path == "" {
		return nil, errors.New("invalid audit log identity or key")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("audit directory: %w", err)
	}
	if err := protectPrivate(dir, true); err != nil {
		return nil, fmt.Errorf("audit directory permissions: %w", err)
	}
	log := &Log{path: path, agentID: agentID, key: append([]byte(nil), key...)}
	snapshot, err := log.Snapshot()
	if err != nil {
		log.Close()
		return nil, err
	}
	if err := snapshot.Close(); err != nil {
		log.Close()
		return nil, err
	}
	log.tip = tipFromSnapshot(snapshot)
	return log, nil
}

func (l *Log) Path() string { return l.path }

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		clear(l.key)
		l.closed = true
	}
	return nil
}

func (l *Log) withLock(work func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errors.New("audit log closed")
	}
	if err := rejectSymlink(l.path + ".lock"); err != nil {
		return err
	}
	if err := rejectSymlink(l.path); err != nil {
		return err
	}
	if err := rejectSymlink(l.path + ".head"); err != nil {
		return err
	}
	// The lock file remains on disk: unlinking it would split concurrent writers
	// between two different inodes. The data file itself may be absent at first.
	f, err := os.OpenFile(l.path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("audit lock: %w", err)
	}
	defer f.Close()
	if err := protectPrivate(l.path+".lock", false); err != nil {
		return err
	}
	if err = lock(f); err != nil {
		return fmt.Errorf("audit lock: %w", err)
	}
	defer unlock(f)
	if _, err := os.Lstat(l.path + ".head"); err == nil {
		if err = protectPrivate(l.path+".head", false); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return work()
}

func rejectSymlink(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("audit path %q is not a regular file", path)
	}
	return nil
}

func (l *Log) mac(f signedFields) (string, error) {
	canonical, err := json.Marshal(f)
	if err != nil {
		return "", err
	}
	h := hmac.New(sha256.New, l.key)
	h.Write([]byte("SENTINEL-AUDIT-v1\n"))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (l *Log) headMAC(sequence uint64, signature string) string {
	h := hmac.New(sha256.New, l.key)
	fmt.Fprintf(h, "SENTINEL-AUDIT-HEAD-v1|%s|%d|%s", l.agentID, sequence, signature)
	return hex.EncodeToString(h.Sum(nil))
}

func (l *Log) verifyHead(records []record) error {
	last := ""
	if len(records) > 0 {
		last = records[len(records)-1].Event.Signature
	}
	return l.verifyHeadAt(uint64(len(records)), last)
}

func (l *Log) verifyHeadAt(sequence uint64, signature string) error {
	data, err := os.ReadFile(l.path + ".head")
	if errors.Is(err, os.ErrNotExist) {
		if sequence == 0 {
			return nil
		}
		return errors.New("audit checkpoint missing")
	}
	if err != nil {
		return err
	}
	if len(data) > 1024 {
		return errors.New("audit checkpoint oversized")
	}
	var c checkpoint
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&c); err != nil {
		return fmt.Errorf("audit checkpoint: %w", err)
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return errors.New("audit checkpoint has trailing data")
	}
	if c.Sequence != sequence || c.Signature != signature {
		return errors.New("audit WAL does not match checkpoint")
	}
	provided, err := hex.DecodeString(c.MAC)
	expected, _ := hex.DecodeString(l.headMAC(c.Sequence, c.Signature))
	if err != nil || !hmac.Equal(provided, expected) {
		return errors.New("audit checkpoint signature mismatch")
	}
	return nil
}

func (l *Log) writeHead(sequence uint64, signature string) error {
	encoded, err := json.Marshal(checkpoint{Sequence: sequence, Signature: signature, MAC: l.headMAC(sequence, signature)})
	if err != nil {
		return err
	}
	tmp := l.path + ".head." + uuid.NewString()
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err = f.Write(encoded); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, l.path+".head"); err != nil {
		return err
	}
	if err := protectPrivate(l.path+".head", false); err != nil {
		return err
	}
	// On Linux, fsync of the temporary file does not durably commit rename's
	// directory entry. Keep the WAL and authenticated checkpoint crash-aligned.
	return syncParentDirectory(l.path + ".head")
}

func detailOK(detail map[string]any) bool {
	if detail == nil || len(detail) > maxDetailKeys {
		return false
	}
	for k, v := range detail {
		if !validID.MatchString(k) {
			return false
		}
		lower := strings.ToLower(k)
		if strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "password") || lower == "code" || lower == "codehash" || lower == "code_hash" {
			return false
		}
		switch x := v.(type) {
		case nil, bool:
		case string:
			if len(x) > 2048 {
				return false
			}
		case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		case json.Number:
			if _, err := x.Int64(); err != nil {
				return false
			}
		case float32, float64:
			return false // Avoid representation drift when JSON is decoded and re-signed.
		default:
			return false
		}
	}
	return true
}

func (l *Log) scan() ([]record, int64, error) {
	f, err := os.OpenFile(l.path, os.O_RDONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("open audit WAL: %w", err)
	}
	defer f.Close()
	if err = protectPrivate(l.path, false); err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if info.Size() > maxWALBytes {
		return nil, 0, errors.New("audit WAL exceeds limit")
	}
	reader := bufio.NewReaderSize(f, maxLineBytes)
	var records []record
	var previous string
	var bytesRead int64
	for {
		line, readErr := reader.ReadSlice('\n')
		if len(line) == 0 && readErr == io.EOF {
			break
		}
		bytesRead += int64(len(line))
		if readErr != nil && readErr != io.EOF {
			return nil, 0, readErr
		}
		rec, err := verifiedRecord(line, len(records)+1, previous, l.agentID, l.key)
		if err != nil {
			return nil, 0, err
		}
		previous = rec.Event.Signature
		records = append(records, rec)
	}
	if err := l.verifyHead(records); err != nil {
		return nil, 0, err
	}
	return records, bytesRead, nil
}

func tipFromSnapshot(snapshot *Snapshot) walTip {
	var digest [sha256.Size]byte
	copy(digest[:], snapshot.contentHash.Sum(nil))
	return walTip{valid: true, size: snapshot.size, count: snapshot.count, signature: snapshot.tip, digest: digest}
}

// hashWALFile reads the complete open file rather than trusting mtime or file
// length. Append writes to this same descriptor after validation.
func hashWALFile(f *os.File) (hash.Hash, int64, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if info.Size() > maxWALBytes {
		return nil, 0, errors.New("audit WAL exceeds limit")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, 0, err
	}
	h := sha256.New()
	size, err := io.Copy(h, io.LimitReader(f, maxWALBytes+1))
	if err != nil {
		return nil, 0, err
	}
	if size != info.Size() || size > maxWALBytes {
		return nil, 0, errors.New("audit WAL changed while hashing")
	}
	return h, size, nil
}

func (l *Log) ensureCurrentWALFile(f *os.File) error {
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	current, err := os.Lstat(l.path)
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !os.SameFile(opened, current) {
		return errors.New("audit WAL path replaced during append")
	}
	return nil
}

func (l *Log) Append(eventType string, detail map[string]any, occurredAt time.Time) (Event, error) {
	if !eventKinds[eventType] || !detailOK(detail) || occurredAt.UnixMilli() < 0 {
		return Event{}, errors.New("invalid audit event")
	}
	const maxSafe = int64(9007199254740991)
	for _, value := range detail {
		switch number := value.(type) {
		case int64:
			if number > maxSafe || number < -maxSafe {
				return Event{}, errors.New("audit detail integer exceeds wire range")
			}
		case uint64:
			if number > uint64(maxSafe) {
				return Event{}, errors.New("audit detail integer exceeds wire range")
			}
		case json.Number:
			parsed, err := number.Int64()
			if err != nil || parsed > maxSafe || parsed < -maxSafe {
				return Event{}, errors.New("audit detail integer exceeds wire range")
			}
		}
	}
	for _, key := range []string{"walSequence", "walSignature", "walPrevious", "reportSource"} {
		if _, reserved := detail[key]; reserved {
			return Event{}, errors.New("reserved audit metadata key")
		}
	}
	// Make an immutable value before lock handoff; callers may reuse their map.
	copyDetail := make(map[string]any, len(detail))
	for k, v := range detail {
		copyDetail[k] = v
	}
	var out Event
	err := l.withLock(func() error {
		flags := os.O_RDWR | os.O_APPEND
		if !l.tip.valid {
			flags |= os.O_CREATE
		}
		f, err := os.OpenFile(l.path, flags, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := protectPrivate(l.path, false); err != nil {
			return err
		}
		if err := l.ensureCurrentWALFile(f); err != nil {
			return err
		}
		var contentHash hash.Hash
		var prev string
		var size int64
		var count int
		if l.tip.valid {
			observedHash, observedSize, err := hashWALFile(f)
			if err != nil {
				return err
			}
			if observedSize == l.tip.size && bytes.Equal(observedHash.Sum(nil), l.tip.digest[:]) {
				if err := l.verifyHeadAt(uint64(l.tip.count), l.tip.signature); err != nil {
					return err
				}
				contentHash, size, count, prev = observedHash, observedSize, l.tip.count, l.tip.signature
			}
		}
		if contentHash == nil {
			snapshot, err := l.snapshotFileLocked(f)
			if err != nil {
				return err
			}
			defer snapshot.Close()
			contentHash, prev, size, count = snapshot.contentHash, snapshot.tip, snapshot.size, snapshot.count
		}
		seq := uint64(count + 1)
		out = Event{EventID: uuid.NewString(), EventType: eventType, OccurredAt: occurredAt.UnixMilli(), Detail: copyDetail, Sequence: seq, Previous: prev}
		signature, err := l.mac(signedFields{seq, prev, l.agentID, out.EventID, out.EventType, out.OccurredAt, out.Detail})
		if err != nil {
			return err
		}
		out.Signature = signature
		encoded, err := json.Marshal(record{seq, prev, l.agentID, out})
		if err != nil {
			return err
		}
		if len(encoded)+1 > maxLineBytes || size+int64(len(encoded)+1) > maxWALBytes {
			return errors.New("audit WAL capacity exceeded")
		}
		if err := l.ensureCurrentWALFile(f); err != nil {
			return err
		}
		line := append(encoded, '\n')
		if _, err = f.Write(line); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
		if err := l.ensureCurrentWALFile(f); err != nil {
			return err
		}
		if err := l.writeHead(seq, out.Signature); err != nil {
			return err
		}
		if err := l.ensureCurrentWALFile(f); err != nil {
			return err
		}
		if _, err := contentHash.Write(line); err != nil {
			return err
		}
		var digest [sha256.Size]byte
		copy(digest[:], contentHash.Sum(nil))
		l.tip = walTip{valid: true, size: size + int64(len(line)), count: count + 1, signature: out.Signature, digest: digest}
		return nil
	})
	if err != nil {
		return Event{}, err
	}
	return out, nil
}

// Pending never drops events. Reconnection callers must not silently send a
// truncated queue: the manager needs an explicit acknowledgement protocol.
func (l *Log) Pending(limit int) ([]Event, error) {
	if limit < 1 || limit > 1024 {
		return nil, errors.New("invalid pending audit limit")
	}
	var events []Event
	err := l.withLock(func() error {
		records, _, err := l.scan()
		if err != nil {
			return err
		}
		if len(records) > limit {
			return fmt.Errorf("pending audit count %d exceeds frame limit %d", len(records), limit)
		}
		bytesUsed := 0
		events = make([]Event, 0, len(records))
		for _, r := range records {
			encoded, err := json.Marshal(r.Event)
			if err != nil {
				return err
			}
			bytesUsed += len(encoded) + 1
			if bytesUsed > maxHelloAuditBytes {
				return errors.New("pending audits exceed hello frame budget")
			}
			events = append(events, r.Event)
		}
		return nil
	})
	return events, err
}

// Events returns the whole verified local history for replay-state recovery.
// Unlike Pending, it is not constrained by the hello frame's 1024-event limit.
func (l *Log) Events() ([]Event, error) {
	var events []Event
	err := l.withLock(func() error {
		records, _, err := l.scan()
		if err != nil {
			return err
		}
		events = make([]Event, 0, len(records))
		for _, r := range records {
			events = append(events, r.Event)
		}
		return nil
	})
	return events, err
}
