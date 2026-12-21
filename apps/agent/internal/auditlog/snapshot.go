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
	"sync"
)

const snapshotStride = 256

type snapshotPoint struct {
	sequence int
	offset   int64
	previous string
}

// Snapshot verifies the entire append-only WAL and its authenticated head once,
// then keeps only sparse offsets. Batches are reverified from their nearest
// checkpoint and cannot read bytes appended after the snapshot was created.
type Snapshot struct {
	file        *os.File
	agentID     string
	key         []byte
	count       int
	tip         string
	size        int64
	points      []snapshotPoint
	contentHash hash.Hash
	mu          sync.Mutex
	closed      bool
}

func verifiedRecord(line []byte, sequence int, previous, agentID string, key []byte) (record, error) {
	if len(line) == 0 || len(line) > maxLineBytes || line[len(line)-1] != '\n' {
		return record{}, fmt.Errorf("audit WAL record %d is truncated or exceeds limit", sequence)
	}
	var rec record
	dec := json.NewDecoder(bytes.NewReader(line[:len(line)-1]))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil {
		return record{}, fmt.Errorf("audit WAL record %d: %w", sequence, err)
	}
	var trailing any
	if dec.Decode(&trailing) != io.EOF {
		return record{}, fmt.Errorf("audit WAL record %d has trailing data", sequence)
	}
	if rec.Sequence != uint64(sequence) || rec.Previous != previous || rec.AgentID != agentID ||
		!validID.MatchString(rec.Event.EventID) || !eventKinds[rec.Event.EventType] ||
		rec.Event.OccurredAt < 0 || !detailOK(rec.Event.Detail) ||
		len(rec.Event.Signature) != 64 {
		return record{}, fmt.Errorf("audit WAL record %d violates chain or schema", sequence)
	}
	canonical, err := json.Marshal(signedFields{
		Sequence: rec.Sequence, Previous: rec.Previous, AgentID: rec.AgentID,
		EventID: rec.Event.EventID, EventType: rec.Event.EventType,
		OccurredAt: rec.Event.OccurredAt, Detail: rec.Event.Detail,
	})
	if err != nil {
		return record{}, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("SENTINEL-AUDIT-v1\n"))
	mac.Write(canonical)
	provided, err := hex.DecodeString(rec.Event.Signature)
	if err != nil || !hmac.Equal(provided, mac.Sum(nil)) || hex.EncodeToString(provided) != rec.Event.Signature {
		return record{}, fmt.Errorf("audit WAL record %d signature mismatch", sequence)
	}
	return rec, nil
}

func (l *Log) Snapshot() (*Snapshot, error) {
	var result *Snapshot
	err := l.withLock(func() error {
		var err error
		result, err = l.snapshotLocked()
		return err
	})
	return result, err
}

func (l *Log) snapshotLocked() (result *Snapshot, err error) {
	file, err := os.OpenFile(l.path, os.O_RDONLY|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	result, err = l.snapshotFileLocked(file)
	if err != nil {
		file.Close()
	}
	return result, err
}

// The caller retains this exact file descriptor through validation and, for
// Append, through the write. A path replacement cannot redirect a validated
// append into a different inode between separate opens.
func (l *Log) snapshotFileLocked(file *os.File) (*Snapshot, error) {
	if err := protectPrivate(l.path, false); err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxWALBytes {
		return nil, errors.New("audit WAL exceeds limit")
	}
	reader := bufio.NewReaderSize(io.NewSectionReader(file, 0, info.Size()), maxLineBytes)
	contentHash := sha256.New()
	points := []snapshotPoint{{sequence: 0, offset: 0, previous: ""}}
	count := 0
	var offset int64
	previous := ""
	for offset < info.Size() {
		if count > 0 && count%snapshotStride == 0 {
			points = append(points, snapshotPoint{sequence: count, offset: offset, previous: previous})
		}
		line, readErr := reader.ReadSlice('\n')
		if readErr != nil && readErr != io.EOF {
			return nil, readErr
		}
		rec, err := verifiedRecord(line, count+1, previous, l.agentID, l.key)
		if err != nil {
			return nil, err
		}
		if _, err := contentHash.Write(line); err != nil {
			return nil, err
		}
		count++
		offset += int64(len(line))
		previous = rec.Event.Signature
	}
	if offset != info.Size() {
		return nil, errors.New("audit WAL snapshot size changed")
	}
	if err := l.verifyHeadAt(uint64(count), previous); err != nil {
		return nil, err
	}
	return &Snapshot{
		file: file, agentID: l.agentID, key: append([]byte(nil), l.key...),
		count: count, tip: previous, size: info.Size(), points: points, contentHash: contentHash,
	}, nil
}

func (s *Snapshot) Count() int        { return s.count }
func (s *Snapshot) Signature() string { return s.tip }

func (s *Snapshot) Batch(after, maxEvents, maxBytes int) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || after < 0 || after > s.count || maxEvents < 1 || maxEvents > 256 || maxBytes < 1 || maxBytes > 8<<20 {
		return nil, errors.New("invalid audit snapshot range")
	}
	if after == s.count {
		return []Event{}, nil
	}
	point := s.points[after/snapshotStride]
	reader := bufio.NewReaderSize(io.NewSectionReader(s.file, point.offset, s.size-point.offset), maxLineBytes)
	sequence := point.sequence
	previous := point.previous
	for sequence < after {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		rec, err := verifiedRecord(line, sequence+1, previous, s.agentID, s.key)
		if err != nil {
			return nil, err
		}
		sequence++
		previous = rec.Event.Signature
	}
	events := make([]Event, 0, maxEvents)
	bytesUsed := 0
	for sequence < s.count && len(events) < maxEvents {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			return nil, err
		}
		rec, err := verifiedRecord(line, sequence+1, previous, s.agentID, s.key)
		if err != nil {
			return nil, err
		}
		encoded, err := json.Marshal(rec.Event)
		if err != nil {
			return nil, err
		}
		if bytesUsed+len(encoded)+1 > maxBytes {
			if len(events) == 0 {
				return nil, errors.New("single audit event exceeds batch budget")
			}
			break
		}
		bytesUsed += len(encoded) + 1
		rec.Event.Sequence = rec.Sequence
		rec.Event.Previous = rec.Previous
		events = append(events, rec.Event)
		sequence++
		previous = rec.Event.Signature
	}
	return events, nil
}

func (s *Snapshot) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	clear(s.key)
	return s.file.Close()
}
