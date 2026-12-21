package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
)

// GuardManifest is immutable administrative enrollment metadata. Unlike the
// Agent's encrypted config, it resides beside guard.secret in a Guard-only
// directory and is never writable by the restricted Agent process.
type GuardManifest struct {
	Version        int    `json:"version"`
	AgentID        string `json:"agentId"`
	ManagerURL     string `json:"managerUrl"`
	CertPin        string `json:"certPin"`
	CAPath         string `json:"caPath"`
	CASHA256       string `json:"caSha256"`
	GuardIPC       string `json:"guardIpc"`
	AgentAuditPath string `json:"agentAuditPath"`
	rootCAs        *x509.CertPool
}

func (m GuardManifest) RootCAs() *x509.CertPool { return m.rootCAs }

func expectedGuardIPC() string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\SentinelAgent-guard`
	}
	return "/run/sentinel-agent/guard/guard.sock"
}

func (m GuardManifest) validate(path string) error {
	u, err := url.Parse(m.ManagerURL)
	if err != nil || u.Scheme != "wss" || u.Host == "" || u.Path != "/ws/agent" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid Guard manager WSS endpoint")
	}
	if m.Version != 2 || !idPattern.MatchString(m.AgentID) || !pinPattern.MatchString(m.CertPin) || m.GuardIPC != expectedGuardIPC() ||
		!filepath.IsAbs(m.AgentAuditPath) || filepath.Clean(m.AgentAuditPath) != m.AgentAuditPath {
		return errors.New("invalid Guard trusted manifest")
	}
	if (m.CAPath == "") != (m.CASHA256 == "") {
		return errors.New("Guard CA path and checksum must be paired")
	}
	if m.CAPath != "" && (!filepath.IsAbs(m.CAPath) || filepath.Clean(m.CAPath) != m.CAPath || filepath.Dir(m.CAPath) != filepath.Dir(path) || !pinPattern.MatchString(m.CASHA256)) {
		return errors.New("Guard CA must be a pinned private copy beside its manifest")
	}
	return nil
}

// LoadGuardManifest validates file, parent ACL/owner, strict JSON fields and
// optional private CA bytes before the Guard creates any network client or WAL.
func LoadGuardManifest(path string) (GuardManifest, error) {
	var m GuardManifest
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return m, errors.New("Guard manifest path must be absolute and canonical")
	}
	parent := filepath.Dir(path)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return m, err
	}
	if !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		return m, errors.New("Guard manifest parent is not a directory")
	}
	if err := checkGuardPrivateDir(parent, parentInfo); err != nil {
		return m, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return m, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > 4096 {
		return m, errors.New("Guard manifest must be a bounded regular file")
	}
	if err := checkGuardSecretPermissions(path, info); err != nil {
		return m, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err := rejectManifestDuplicateKeys(data); err != nil {
		return GuardManifest{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return GuardManifest{}, errors.New("invalid Guard manifest JSON")
	}
	var trailing json.RawMessage
	if decoder.Decode(&trailing) != io.EOF {
		return GuardManifest{}, errors.New("Guard manifest has trailing content")
	}
	if err := m.validate(path); err != nil {
		return GuardManifest{}, err
	}
	if m.CAPath == "" {
		return m, nil
	}
	caInfo, err := os.Lstat(m.CAPath)
	if err != nil {
		return GuardManifest{}, err
	}
	if !caInfo.Mode().IsRegular() || caInfo.Mode()&os.ModeSymlink != 0 || caInfo.Size() < 1 || caInfo.Size() > 256<<10 {
		return GuardManifest{}, errors.New("Guard CA must be a bounded private regular file")
	}
	if err := checkGuardSecretPermissions(m.CAPath, caInfo); err != nil {
		return GuardManifest{}, err
	}
	pem, err := os.ReadFile(m.CAPath)
	if err != nil {
		return GuardManifest{}, err
	}
	sum := sha256.Sum256(pem)
	if hex.EncodeToString(sum[:]) != m.CASHA256 {
		return GuardManifest{}, errors.New("Guard CA checksum mismatch")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return GuardManifest{}, errors.New("Guard CA contains no valid PEM certificates")
	}
	m.rootCAs = pool
	return m, nil
}

func rejectManifestDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("Guard manifest must be one JSON object")
	}
	seen := make(map[string]bool, 8)
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok || seen[name] {
			return errors.New("Guard manifest has a duplicate field")
		}
		seen[name] = true
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
	}
	last, err := dec.Token()
	if err != nil || last != json.Delim('}') {
		return errors.New("Guard manifest object is incomplete")
	}
	var trailing json.RawMessage
	if dec.Decode(&trailing) != io.EOF {
		return errors.New("Guard manifest has trailing content")
	}
	return nil
}
