//go:build !windows

package diskscan

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// localDiskFSTypes lists real local block/disk filesystems mounted on Linux and KylinOS.
var localDiskFSTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true,
	"xfs": true, "btrfs": true, "f2fs": true,
	"zfs": true, "jfs": true, "reiserfs": true,
	"vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "fuseblk": true,
	"ufs": true, "ocfs2": true, "gfs2": true,
	"rootfs": true,
}

// excludedFSTypes lists virtual, pseudo, container-layer, and network filesystems
// that full-disk scanning must never descend into.
var excludedFSTypes = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true,
	"tmpfs": true, "cgroup": true, "cgroup2": true, "pstore": true,
	"securityfs": true, "debugfs": true, "tracefs": true, "configfs": true,
	"fusectl": true, "hugetlbfs": true, "mqueue": true, "autofs": true,
	"efivarfs": true, "bpf": true, "nsfs": true, "binfmt_misc": true,
	"rpc_pipefs": true, "sunrpc": true, "ramfs": true, "squashfs": true,
	"overlay": true, "overlayfs": true,
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true,
	"sshfs": true, "fuse.sshfs": true, "fuse.gvfsd-fuse": true,
	"fuse.portal": true, "fuse.lxcfs": true, "9p": true, "vmhgfs": true,
	"fuse.vmhgfs-fuse": true,
}

func unescapeProcMountPath(raw string) string {
	// /proc/mounts encodes space, tab, newline, backslash as octal escapes.
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return filepath.Clean(r.Replace(raw))
}

// ParseProcMounts extracts local disk scan roots and excluded non-local/pseudo
// mountpoints from Linux / KylinOS /proc/mounts content.
func ParseProcMounts(content string) (roots []string, excludedMounts map[string]bool) {
	excludedMounts = make(map[string]bool)
	localMounts := make([]string, 0, 8)
	seenLocal := make(map[string]bool)
	hasRoot := false

	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		mountPoint := unescapeProcMountPath(fields[1])
		fsType := strings.ToLower(fields[2])
		if mountPoint == "" || !strings.HasPrefix(mountPoint, "/") {
			continue
		}
		if excludedFSTypes[fsType] || strings.HasPrefix(fsType, "fuse.") {
			if mountPoint != "/" {
				excludedMounts[mountPoint] = true
			}
			continue
		}
		if localDiskFSTypes[fsType] {
			if mountPoint == "/" {
				hasRoot = true
			}
			if !seenLocal[mountPoint] {
				seenLocal[mountPoint] = true
				localMounts = append(localMounts, mountPoint)
			}
		}
	}

	// Place dedicated local data mounts (e.g. /u01, /data, /opt, /srv, /mnt/biz)
	// BEFORE "/" so separate business partitions are scanned first; WalkFullDisk
	// deduplicates every visited directory via (dev, ino) so nothing is walked twice.
	dataMounts := make([]string, 0, len(localMounts))
	for _, mp := range localMounts {
		if mp == "/" || mp == "/boot" || mp == "/boot/efi" {
			continue
		}
		dataMounts = append(dataMounts, mp)
	}
	roots = append(roots, dataMounts...)
	if hasRoot || len(roots) == 0 {
		roots = append(roots, "/")
	}
	return roots, excludedMounts
}

func osLocalDiskRoots() ([]string, map[string]bool) {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return []string{"/"}, nil
	}
	return ParseProcMounts(string(data))
}

func isSymlinkOrReparse(_ string, d os.DirEntry) bool {
	return d.Type()&os.ModeSymlink != 0
}

// dirIdentity uses (dev, ino) on Linux / KylinOS so bind mounts and hard-linked
// mount views are never traversed twice.
func dirIdentity(path string, d os.DirEntry) string {
	if d != nil {
		if info, err := d.Info(); err == nil {
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
				return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
			}
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
			return fmt.Sprintf("%d:%d", st.Dev, st.Ino)
		}
	}
	return filepath.Clean(path)
}
