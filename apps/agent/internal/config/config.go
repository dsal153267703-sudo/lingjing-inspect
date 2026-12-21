// Package config stores an enrolled endpoint's identity in encrypted form.
package config

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
)

type Config struct {
	ManagerURL   string `json:"managerUrl"`
	AgentID      string `json:"agentId"`
	Token        string `json:"token"`
	CertPin      string `json:"certPin"`
	CAPath       string `json:"caPath,omitempty"`
	DeviceSecret string `json:"deviceSecret"` // standard Base64, exactly 32 bytes
	BootID       string `json:"bootId"`
	Version      string `json:"version"`
	GuardIPC     string `json:"guardIpc"`
	AuditPath    string `json:"auditPath"`
	ControlIPC   string `json:"controlIpc,omitempty"`
	DesktopUID   uint32 `json:"desktopUid,omitempty"`
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$`)
var pinPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (c Config) Validate() error {
	u, err := url.Parse(c.ManagerURL)
	if err != nil || u.Scheme != "wss" || u.Host == "" || u.Path != "/ws/agent" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid manager WSS URL")
	}
	if !idPattern.MatchString(c.AgentID) || !idPattern.MatchString(c.BootID) || len(c.Token) < 32 || len(c.Token) > 4096 || !pinPattern.MatchString(c.CertPin) || len(c.Version) == 0 || len(c.Version) > 256 {
		return errors.New("invalid endpoint enrollment")
	}
	secret, err := base64.StdEncoding.DecodeString(c.DeviceSecret)
	if err != nil || len(secret) != 32 || base64.StdEncoding.EncodeToString(secret) != c.DeviceSecret {
		return errors.New("invalid device secret")
	}
	if c.CAPath != "" && !filepath.IsAbs(c.CAPath) {
		return errors.New("caPath must be an absolute path")
	}
	return nil
}
func (c Config) Secret() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(c.DeviceSecret)
}

// RootCAs loads an optional pinned private CA bundle configured in the sealed
// enrollment config so intranet deployments do not have to pollute the global
// OS root store. Returning nil falls back to the OS trust store.
func (c Config) RootCAs() (*x509.CertPool, error) {
	if c.CAPath == "" {
		return nil, nil
	}
	if !filepath.IsAbs(c.CAPath) {
		return nil, errors.New("caPath must be an absolute path")
	}
	info, err := os.Lstat(c.CAPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("caPath must be a regular file")
	}
	if info.Size() == 0 || info.Size() > 256<<10 {
		return nil, errors.New("caPath file size out of bounds")
	}
	pemBytes, err := os.ReadFile(c.CAPath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, errors.New("caPath contains no valid PEM certificates")
	}
	return pool, nil
}

type sealed struct {
	Version    int    `json:"version"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

var aad = []byte("sentinel-inspect-agent-config:v1")

func checkRegular(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("agent configuration must be regular file")
	}
	return nil
}

// CreateEncrypted is for initial trusted enrollment only. It does not replace
// existing keys or configuration. Keep keyPath in an administrator-only store.
func CreateEncrypted(path, keyPath string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if path == keyPath {
		return errors.New("configuration and key paths must differ")
	}
	if _, err := os.Lstat(path); err == nil {
		return errors.New("configuration already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	defer clear(key)
	keyFile, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer keyFile.Close()
	if err := securePrivateFile(keyPath); err != nil {
		return err
	}
	if _, err := keyFile.Write(key); err != nil {
		return err
	}
	if err := keyFile.Sync(); err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	plain, err := json.Marshal(c)
	if err != nil {
		return err
	}
	defer clear(plain)
	ciphertext := aead.Seal(nil, nonce, plain, aad)
	data, err := json.Marshal(sealed{1, base64.StdEncoding.EncodeToString(nonce), base64.StdEncoding.EncodeToString(ciphertext)})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := securePrivateFile(path); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

// LoadEncrypted fails closed if either file is missing, changed or corrupted.
func LoadEncrypted(path, keyPath string) (Config, error) {
	return loadEncrypted(path, keyPath, checkPrivateFile)
}

// LoadEncryptedForGuard accepts only config/key files owned by the exact
// dedicated Agent identity. It does not loosen LoadEncrypted's ordinary
// owner check for a privileged caller.
func LoadEncryptedForGuard(path, keyPath string, agentUID uint32) (Config, error) {
	return loadEncrypted(path, keyPath, func(p string) error { return checkGuardReadableConfig(p, agentUID) })
}

func loadEncrypted(path, keyPath string, checkPermissions func(string) error) (Config, error) {
	var c Config
	if path == keyPath {
		return c, errors.New("configuration and key paths must differ")
	}
	if err := checkRegular(keyPath); err != nil {
		return c, err
	}
	if err := checkRegular(path); err != nil {
		return c, err
	}
	if err := checkPermissions(keyPath); err != nil {
		return c, err
	}
	if err := checkPermissions(path); err != nil {
		return c, err
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return c, err
	}
	defer clear(key)
	if len(key) != 32 {
		return c, errors.New("invalid configuration key")
	}
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil {
		return c, err
	}
	if len(data) > 64<<10 {
		return c, errors.New("configuration too large")
	}
	var wrapped sealed
	if err := json.Unmarshal(data, &wrapped); err != nil {
		return c, errors.New("invalid encrypted configuration")
	}
	if wrapped.Version != 1 {
		return c, errors.New("unknown configuration version")
	}
	nonce, err := base64.StdEncoding.DecodeString(wrapped.Nonce)
	if err != nil {
		return c, errors.New("invalid encrypted configuration")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(wrapped.Ciphertext)
	if err != nil {
		return c, errors.New("invalid encrypted configuration")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return c, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return c, err
	}
	if len(nonce) != aead.NonceSize() {
		return c, errors.New("invalid encrypted configuration")
	}
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return c, errors.New("configuration authentication failed")
	}
	defer clear(plain)
	if err := json.Unmarshal(plain, &c); err != nil {
		return Config{}, errors.New("invalid decrypted configuration")
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Fingerprint returns the canonical leaf DER pin used by transport.Client.
func Fingerprint(der []byte) string { sum := sha256.Sum256(der); return hex.EncodeToString(sum[:]) }
