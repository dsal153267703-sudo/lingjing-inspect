//go:build linux

package joboutbox

import "os"

// A file Sync alone does not persist its newly linked or removed directory
// entry after a sudden Linux power loss. Sync the containing directory too.
func syncOutboxDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
