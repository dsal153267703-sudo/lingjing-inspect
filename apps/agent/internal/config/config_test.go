package config

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture() Config {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	return Config{ManagerURL: "wss://intranet.example/ws/agent", AgentID: "agent-a", Token: strings.Repeat("t", 32), CertPin: strings.Repeat("a", 64), DeviceSecret: base64.StdEncoding.EncodeToString(secret), BootID: "boot-a", Version: "1.0"}
}
func TestEncryptedConfigRoundTripAndTamper(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "agent.enc")
	key := filepath.Join(d, "agent.key")
	cfg := fixture()
	if err := CreateEncrypted(p, key, cfg); err != nil {
		t.Fatal(err)
	}
	if err := CreateEncrypted(p, key, cfg); err == nil {
		t.Fatal("overwrote enrollment")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(cfg.Token)) || bytes.Contains(data, []byte(cfg.DeviceSecret)) {
		t.Fatal("secret stored in plaintext")
	}
	got, err := LoadEncrypted(p, key)
	if err != nil || got != cfg {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	data[len(data)-5] ^= 1
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEncrypted(p, key); err == nil {
		t.Fatal("tampering accepted")
	}
}
func TestConfigRequiresPinnedWSS(t *testing.T) {
	cfg := fixture()
	for _, url := range []string{"http://intranet.example/ws/agent", "wss://intranet.example/other", "wss://user:pass@intranet.example/ws/agent", "wss://intranet.example/ws/agent?token=secret"} {
		cfg.ManagerURL = url
		if err := cfg.Validate(); err == nil {
			t.Fatalf("accepted %s", url)
		}
	}
}
