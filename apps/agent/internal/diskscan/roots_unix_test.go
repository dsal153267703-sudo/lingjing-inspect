//go:build !windows

package diskscan

import (
	"testing"
)

func TestParseProcMountsLinuxAndKylinOS(t *testing.T) {
	sample := `
sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
udev /dev devtmpfs rw,nosuid,relatime 0 0
tmpfs /run tmpfs rw,nosuid,nodev 0 0
/dev/sda2 / ext4 rw,relatime,errors=remount-ro 0 0
/dev/sdb1 /u01 xfs rw,relatime 0 0
/dev/sdc1 /mnt/biz\040data ext4 rw,relatime 0 0
overlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0
10.1.2.3:/export/nas /mnt/nas nfs4 rw,relatime 0 0
//10.1.2.4/share /mnt/smb cifs rw 0 0
/dev/loop0 /snap/core22/100 squashfs ro 0 0
`
	roots, excluded := ParseProcMounts(sample)
	if len(roots) != 3 || roots[0] != "/u01" || roots[1] != "/mnt/biz data" || roots[2] != "/" {
		t.Fatalf("expected dedicated local data mounts before /, got %v", roots)
	}
	for _, mustExclude := range []string{"/sys", "/proc", "/dev", "/run", "/mnt/nas", "/mnt/smb", "/snap/core22/100", "/var/lib/docker/overlay2/abc/merged"} {
		if !excluded[mustExclude] {
			t.Errorf("expected excluded mount %q, got %v", mustExclude, excluded)
		}
	}
	for _, mustInclude := range []string{"/", "/u01", "/mnt/biz data"} {
		if excluded[mustInclude] {
			t.Errorf("local disk mount %q was wrongly excluded", mustInclude)
		}
	}
}
