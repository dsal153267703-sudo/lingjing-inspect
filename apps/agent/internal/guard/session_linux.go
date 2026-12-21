//go:build linux

package guard

import "os"

func protectGuardSessionFile(_ string) error { return nil }

func syncGuardSessionDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
