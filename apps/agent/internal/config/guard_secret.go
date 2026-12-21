package config

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// LoadGuardSecret reads the Guard-only credential from a separate OS-protected
// file. It is never part of Config, which the lower-privilege Agent must read.
// The installer writes canonical standard Base64 (32 bytes) with no embedded
// whitespace. A single trailing newline is permitted for shell tooling.
func LoadGuardSecret(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("guard secret path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 44 || info.Size() > 46 {
		return nil, errors.New("guard secret must be a bounded regular file")
	}
	if err := checkGuardSecretPermissions(path, info); err != nil {
		return nil, err
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	value := strings.TrimSuffix(strings.TrimSuffix(string(encoded), "\n"), "\r")
	if len(value) != 44 || strings.ContainsAny(value, " \t\r\n") {
		return nil, errors.New("invalid guard secret encoding")
	}
	secret, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(secret) != 32 || base64.StdEncoding.EncodeToString(secret) != value {
		clear(secret)
		return nil, errors.New("invalid guard secret")
	}
	return secret, nil
}

// CheckGuardPrivateFile applies the same owner and ACL policy as guard.secret
// to other bounded Guard-only state, without interpreting its contents.
func CheckGuardPrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("Guard state must be a private regular file")
	}
	return checkGuardSecretPermissions(path, info)
}
