package config

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeTrustedManifestFixture(t *testing.T, dir string, manifest GuardManifest) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		if err := securePrivateFile(dir); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "guard-manifest.json")
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := securePrivateFile(path); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestGuardManifestFailsClosedAndIgnoresAgentWritableConfig(t *testing.T) {
	dir := t.TempDir()
	trusted := GuardManifest{Version: 2, AgentID: "real-agent", ManagerURL: "wss://manager.example.invalid/ws/agent", CertPin: strings.Repeat("a", 64), GuardIPC: expectedGuardIPC(), AgentAuditPath: filepath.Join(t.TempDir(), "agent.wal")}
	path := writeTrustedManifestFixture(t, dir, trusted)
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		got, err := LoadGuardManifest(path)
		if err != nil || got.AgentID != trusted.AgentID || got.ManagerURL != trusted.ManagerURL || got.CertPin != trusted.CertPin {
			t.Fatalf("trusted manifest not loaded: %+v err=%v", got, err)
		}
	}
	// The Agent can rewrite its own encrypted config/key on Linux. It must not
	// become the source of Guard reporting identity or pinned network target.
	agentDir := t.TempDir()
	deviceKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x55}, 32))
	attackerConfig := Config{AgentID: "attacker-agent", ManagerURL: "wss://attacker.example.invalid/ws/agent", Token: strings.Repeat("t", 32), CertPin: strings.Repeat("b", 64), DeviceSecret: deviceKey, BootID: "boot-id", Version: "1", AuditPath: filepath.Join(agentDir, "agent.wal")}
	if err := CreateEncrypted(filepath.Join(agentDir, "agent.enc.json"), filepath.Join(agentDir, "config.key"), attackerConfig); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		got, err := LoadGuardManifest(path)
		if err != nil || got.AgentID == attackerConfig.AgentID || got.ManagerURL == attackerConfig.ManagerURL || got.CertPin == attackerConfig.CertPin {
			t.Fatalf("Agent config redirected Guard trust: %+v err=%v", got, err)
		}
	}
	if _, err := LoadGuardManifest(filepath.Join(t.TempDir(), "missing-guard-manifest.json")); err == nil {
		t.Fatal("missing Guard trusted manifest was accepted")
	}
	if _, err := LoadGuardManifest("relative/guard-manifest.json"); err == nil {
		t.Fatal("relative Guard manifest path was accepted")
	}
}

func TestGuardManifestRejectsDuplicateTrustFields(t *testing.T) {
	for _, payload := range []string{
		`{"version":2,"agentId":"one","agentId":"two"}`,
		`{"version":2,"agentId":"one","agent\u0049d":"two"}`,
	} {
		if err := rejectManifestDuplicateKeys([]byte(payload)); err == nil {
			t.Fatal("duplicate trusted identity accepted")
		}
	}
}
