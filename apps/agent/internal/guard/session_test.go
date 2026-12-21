package guard

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"sentinel-inspect/agent/internal/config"
)

func TestGuardManagerSessionPersistsAndRejectsTampering(t *testing.T) {
	s, _ := fixture(t)
	s.GuardSessionPath = filepath.Join(t.TempDir(), "guard.wal.session")
	const generation = "0123456789abcdef0123456789abcdef"
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		// A non-root process must not be able to establish Guard-only state.
		if err := s.persistSessionNonce(generation); err == nil {
			t.Fatal("non-root process created a trusted Guard session store")
		}
		return
	}
	if err := s.persistSessionNonce(generation); err != nil {
		t.Fatal(err)
	}
	restarted := &Supervisor{Config: config.Config{AgentID: s.Config.AgentID}, Secret: s.Secret, GuardSessionPath: s.GuardSessionPath}
	if err := restarted.loadSessionNonce(); err != nil || restarted.currentSessionNonce() != generation {
		t.Fatalf("Guard session generation not restored: %q, %v", restarted.currentSessionNonce(), err)
	}
	data, err := os.ReadFile(s.GuardSessionPath)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(generation), []byte("1123456789abcdef0123456789abcdef"), 1)
	if err := os.WriteFile(s.GuardSessionPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := restarted.loadSessionNonce(); err == nil {
		t.Fatal("tampered Guard session generation survived restart")
	}
}
