package guard

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"sentinel-inspect/agent/internal/bootid"
	"sentinel-inspect/agent/internal/config"
)

var guardSessionNoncePattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type persistedGuardSession struct {
	Version           int    `json:"version"`
	AgentID           string `json:"agentId"`
	BootID            string `json:"bootId"`
	GuardSessionNonce string `json:"guardSessionNonce"`
	MAC               string `json:"mac"`
}

func (s *Supervisor) sessionMAC(bootID, nonce string) string {
	mac := hmac.New(sha256.New, s.Secret)
	_, _ = fmt.Fprintf(mac, "GUARD-SESSION-v2\n%s\n%s\n%s", s.Config.AgentID, bootID, nonce)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Supervisor) currentSessionNonce() string {
	s.sessionMu.RLock()
	defer s.sessionMu.RUnlock()
	return s.guardSessionNonce
}

// loadSessionNonce is called before the child starts. A file from an older OS
// boot cannot authorize the new boot, even if the manager has not yet rotated
// its Agent hello generation. Corruption fails closed rather than resetting a
// potentially attacker-controlled authorization marker.
func (s *Supervisor) loadSessionNonce() error {
	if s.GuardSessionPath == "" || !filepath.IsAbs(s.GuardSessionPath) || len(s.Secret) != 32 {
		return errors.New("Guard session store is not configured")
	}
	if err := config.CheckGuardPrivateFile(s.GuardSessionPath); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	info, err := os.Stat(s.GuardSessionPath)
	if err != nil || info.Size() < 1 || info.Size() > 512 {
		return errors.New("Guard session store has invalid size")
	}
	data, err := os.ReadFile(s.GuardSessionPath)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var entry persistedGuardSession
	if err := decoder.Decode(&entry); err != nil {
		return errors.New("Guard session store is malformed")
	}
	var trailing json.RawMessage
	if decoder.Decode(&trailing) != io.EOF {
		return errors.New("Guard session store has trailing data")
	}
	if entry.Version != 2 || entry.AgentID != s.Config.AgentID || !guardSessionNoncePattern.MatchString(entry.GuardSessionNonce) ||
		!hmac.Equal([]byte(entry.MAC), []byte(s.sessionMAC(entry.BootID, entry.GuardSessionNonce))) {
		return errors.New("Guard session integrity mismatch")
	}
	currentBootID, err := bootid.Current()
	if err != nil {
		return err
	}
	if entry.BootID == currentBootID {
		s.sessionMu.Lock()
		s.guardSessionNonce = entry.GuardSessionNonce
		s.sessionMu.Unlock()
	}
	return nil
}

// persistSessionNonce writes a Guard-only HMAC-sealed generation before making
// it available to the permit path. Failed persistence never updates memory.
func (s *Supervisor) persistSessionNonce(nonce string) error {
	if !guardSessionNoncePattern.MatchString(nonce) {
		return errors.New("invalid manager Guard session nonce")
	}
	if s.GuardSessionPath == "" {
		// Direct Supervisor unit fixtures have no persistent filesystem state;
		// the production Run path requires GuardSessionPath and cannot use this.
		s.sessionMu.Lock()
		s.guardSessionNonce = nonce
		s.sessionMu.Unlock()
		return nil
	}
	if !filepath.IsAbs(s.GuardSessionPath) || len(s.Secret) != 32 {
		return errors.New("invalid Guard session store")
	}
	bootID, err := bootid.Current()
	if err != nil {
		return err
	}
	entry := persistedGuardSession{Version: 2, AgentID: s.Config.AgentID, BootID: bootID, GuardSessionNonce: nonce}
	entry.MAC = s.sessionMAC(entry.BootID, entry.GuardSessionNonce)
	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	if len(data) > 512 {
		return errors.New("Guard session store exceeds limit")
	}
	if err := config.CheckGuardPrivateFile(s.GuardSessionPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(s.GuardSessionPath)
	f, err := os.CreateTemp(parent, ".guard-session-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return err
	}
	if err := protectGuardSessionFile(f.Name()); err != nil {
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
	if err := os.Rename(f.Name(), s.GuardSessionPath); err != nil {
		return err
	}
	if err := syncGuardSessionDir(parent); err != nil {
		return err
	}
	s.sessionMu.Lock()
	s.guardSessionNonce = nonce
	s.sessionMu.Unlock()
	return nil
}
