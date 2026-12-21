package config

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGuardSecretIsSeparateAndPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.secret")
	secret := bytes.Repeat([]byte{0x91}, 32)
	encoded := base64.StdEncoding.EncodeToString(secret)
	if err := os.WriteFile(path, []byte(encoded+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := securePrivateFile(path); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		loaded, err := LoadGuardSecret(path)
		if err != nil || !bytes.Equal(loaded, secret) {
			t.Fatalf("private Guard key was not loaded: %v", err)
		}
		clear(loaded)
	}
	if err := os.WriteFile(path, []byte("not a Guard key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGuardSecret(path); err == nil {
		t.Fatal("malformed Guard secret accepted")
	}
	if _, err := LoadGuardSecret("relative/guard.secret"); err == nil {
		t.Fatal("relative Guard key path accepted")
	}
}
