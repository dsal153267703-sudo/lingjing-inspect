package guard

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
)

type guardAck struct {
	Sequence  uint64 `json:"sequence"`
	Signature string `json:"signature"`
	MAC       string `json:"mac"`
}

func (s *Supervisor) ackMAC(sequence uint64, signature string) string {
	mac := hmac.New(sha256.New, s.Secret)
	_, _ = fmt.Fprintf(mac, "GUARD-HTTP-ACK-v2|%s|%d|%s", s.Config.AgentID, sequence, signature)
	return hex.EncodeToString(mac.Sum(nil))
}

func snapshotSignature(snapshot *auditlog.Snapshot, sequence uint64) (string, error) {
	if sequence == 0 {
		return "", nil
	}
	if sequence > uint64(snapshot.Count()) {
		return "", errors.New("manager Guard cursor exceeds local WAL")
	}
	events, err := snapshot.Batch(int(sequence-1), 1, 64<<10)
	if err != nil {
		return "", err
	}
	if len(events) != 1 || events[0].Sequence != sequence {
		return "", errors.New("local Guard cursor missing")
	}
	return events[0].Signature, nil
}

func (s *Supervisor) readAck(snapshot *auditlog.Snapshot) (guardAck, error) {
	if s.GuardAckPath == "" {
		return guardAck{}, nil
	}
	s.ackMu.RLock()
	defer s.ackMu.RUnlock()
	info, err := os.Lstat(s.GuardAckPath)
	if errors.Is(err, os.ErrNotExist) {
		return guardAck{}, nil
	}
	if err != nil {
		return guardAck{}, err
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 512 {
		return guardAck{}, errors.New("Guard ACK file is invalid")
	}
	data, err := os.ReadFile(s.GuardAckPath)
	if err != nil {
		return guardAck{}, err
	}
	var ack guardAck
	if err := json.Unmarshal(data, &ack); err != nil {
		return guardAck{}, err
	}
	expected, err := snapshotSignature(snapshot, ack.Sequence)
	if err != nil {
		return guardAck{}, err
	}
	if ack.Sequence == 0 || ack.Signature != expected || !hmac.Equal([]byte(ack.MAC), []byte(s.ackMAC(ack.Sequence, ack.Signature))) {
		return guardAck{}, errors.New("Guard ACK integrity mismatch")
	}
	return ack, nil
}

func (s *Supervisor) writeAck(ack guardAck) error {
	if s.GuardAckPath == "" {
		return nil
	}
	if !filepath.IsAbs(s.GuardAckPath) || ack.Sequence == 0 || len(s.Secret) != 32 {
		return errors.New("invalid Guard ACK path or key")
	}
	ack.MAC = s.ackMAC(ack.Sequence, ack.Signature)
	data, err := json.Marshal(ack)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.GuardAckPath), ".guard-ack-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := protectGuardSessionFile(f.Name()); err != nil {
		return err
	}
	s.ackMu.Lock()
	defer s.ackMu.Unlock()
	if info, err := os.Lstat(s.GuardAckPath); err == nil && !info.Mode().IsRegular() {
		return errors.New("Guard ACK path replaced")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(f.Name(), s.GuardAckPath); err != nil {
		return err
	}
	return syncGuardSessionDir(filepath.Dir(s.GuardAckPath))
}

func (s *Supervisor) walUpToDateIdle() bool {
	if s.lastSyncedSeq == 0 || s.GuardAckPath == "" {
		return false
	}
	walInfo, err := os.Lstat(s.Audit.Path())
	if err != nil || !walInfo.Mode().IsRegular() {
		return false
	}
	if walInfo.Size() != s.lastSyncedWalSize || walInfo.ModTime().UnixNano() != s.lastSyncedWalModNano {
		return false
	}
	s.ackMu.RLock()
	ackData, err := os.ReadFile(s.GuardAckPath)
	s.ackMu.RUnlock()
	if err != nil || len(ackData) == 0 || len(ackData) > 512 {
		return false
	}
	var ack guardAck
	if err := json.Unmarshal(ackData, &ack); err != nil {
		return false
	}
	return ack.Sequence == s.lastSyncedSeq && ack.Signature == s.lastSyncedSig &&
		hmac.Equal([]byte(ack.MAC), []byte(s.ackMAC(ack.Sequence, ack.Signature)))
}

// ReplayGuardWAL sends authenticated contiguous Guard events in bounded batches
// and only advances the local HMAC-sealed ACK after validating the manager's
// durable cursor against the verified local WAL. Failed posts replay safely.
func (s *Supervisor) ReplayGuardWAL(ctx context.Context) error {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	if s.Audit == nil || len(s.Secret) != 32 {
		return errors.New("Guard WAL unavailable")
	}
	if s.walUpToDateIdle() {
		return nil
	}
	snapshot, err := s.Audit.Snapshot()
	if err != nil {
		return err
	}
	defer snapshot.Close()
	ack, err := s.readAck(snapshot)
	if err != nil {
		s.lastSyncedSeq = 0
		return err
	}
	for request := 0; request < maxHostShutdownBatchRequests && ack.Sequence < uint64(snapshot.Count()); request++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		events, err := snapshot.Batch(int(ack.Sequence), maxHostShutdownBatchEvents, 480<<10)
		if err != nil {
			return err
		}
		if len(events) == 0 || events[0].Sequence != ack.Sequence+1 {
			return errors.New("Guard WAL replay gap")
		}
		type report struct {
			auditlog.Event
			AgentID         string `json:"agentId"`
			GuardKeyVersion int    `json:"guardKeyVersion"`
			WalSequence     uint64 `json:"walSequence"`
			WalPrevious     string `json:"walPrevious"`
		}
		reports := make([]report, 0, len(events))
		for _, event := range events {
			reports = append(reports, report{event, s.Config.AgentID, 2, event.Sequence, event.Previous})
		}
		body, err := json.Marshal(struct {
			AgentID string   `json:"agentId"`
			Events  []report `json:"events"`
		}{s.Config.AgentID, reports})
		if err != nil {
			return err
		}
		if len(body) > maxHostShutdownBatchBytes {
			return errors.New("Guard WAL replay batch exceeds limit")
		}
		response, err := s.postGuardJSON(ctx, "/api/agents/v1/abnormal-exit", body)
		if err != nil {
			return err
		}
		var result struct {
			OK     bool `json:"ok"`
			Cursor struct {
				Sequence  uint64 `json:"sequence"`
				Signature string `json:"signature"`
			} `json:"cursor"`
		}
		if err := json.Unmarshal(response, &result); err != nil {
			return errors.New("Guard report missing durable cursor")
		}
		if !result.OK {
			return errors.New("Guard report was not acknowledged")
		}
		if result.Cursor.Sequence <= ack.Sequence {
			return errors.New("Guard report cursor did not advance")
		}
		signature, err := snapshotSignature(snapshot, result.Cursor.Sequence)
		if err != nil {
			return err
		}
		if signature != result.Cursor.Signature {
			return errors.New("Guard report cursor does not match local WAL")
		}
		ack = guardAck{Sequence: result.Cursor.Sequence, Signature: signature}
		if err := s.writeAck(ack); err != nil {
			return err
		}
	}
	if ack.Sequence > 0 && ack.Sequence == uint64(snapshot.Count()) {
		if walInfo, err := os.Lstat(s.Audit.Path()); err == nil && walInfo.Mode().IsRegular() {
			s.lastSyncedWalSize = walInfo.Size()
			s.lastSyncedWalModNano = walInfo.ModTime().UnixNano()
			s.lastSyncedSeq = ack.Sequence
			s.lastSyncedSig = ack.Signature
		}
	}
	return nil
}

func (s *Supervisor) ReplayLoop(ctx context.Context) {
	_ = s.ReplayGuardWAL(ctx)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.replayWake:
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			_ = s.ReplayGuardWAL(attempt)
			cancel()
		case <-ticker.C:
			attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
			_ = s.ReplayGuardWAL(attempt)
			cancel()
		}
	}
}

func (s *Supervisor) requestReplay() {
	if s.replayWake == nil {
		return
	}
	select {
	case s.replayWake <- struct{}{}:
	default:
	}
}
