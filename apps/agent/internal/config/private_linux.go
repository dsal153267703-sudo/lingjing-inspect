//go:build linux

package config

import "os"

func securePrivateFile(path string) error { return os.Chmod(path, 0600) }
