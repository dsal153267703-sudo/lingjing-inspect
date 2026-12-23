package executor

import (
	"runtime"
	"testing"
)

func TestConfigAuditDirectoryAllowlist(t *testing.T) {
	for _, tc := range []struct {
		goos string
		path string
	}{
		{"linux", "/etc/ssh"},
		{"linux", "/opt/业务系统/conf"},
		{"linux", "/srv/app-config"},
		{"linux", "/usr/local/nginx/conf"},
		{"linux", "/var/www/site-a"},
		{"windows", `C:\Program Files\Sentinel QA\config`},
		{"windows", `C:\Program Files (x86)\Vendor\config`},
		{"windows", `C:\ProgramData\Sentinel QA\config`},
	} {
		if !isAllowedConfigDirectoryForOS(tc.path, tc.goos) {
			t.Errorf("rejected approved %s directory %q", tc.goos, tc.path)
		}
	}
	directory := "/etc/ssh"
	if runtime.GOOS == "windows" {
		directory = `C:\ProgramData\Sentinel QA\config`
	}
	if !isAllowedConfigDirectory(directory) {
		t.Fatalf("read-only command rejected approved directory %q", directory)
	}
}

func TestConfigAuditDirectoryRejectsTraversalSecretsCommandsAndExecutablePaths(t *testing.T) {
	for _, tc := range []struct {
		goos string
		path string
	}{
		{"linux", "etc/ssh"},
		{"linux", "/etc/ssh/../shadow"},
		{"linux", "/etc//ssh"},
		{"linux", "/etc/ssh/"},
		{"linux", "/etc/ssh\x00other"},
		{"linux", "/etc/ssh\n/other"},
		{"linux", "/etc/ssh;touch /tmp/x"},
		{"linux", "/etc/ssh$(id)"},
		{"linux", "/etc/private"},
		{"linux", "/etc/ssh/sshd_config.sh"},
		{"linux", "/data/app"},
		{"linux", "/app/config"},
		{"linux", "/u01/erp/config"},
		{"linux", "/var/www-other"},
		{"windows", `D:\app\config`},
		{"windows", `C:ProgramData\app`},
		{"windows", `\\server\share\config`},
		{"windows", `\\?\C:\ProgramData\app`},
		{"windows", `C:\ProgramData\app\..\secret`},
		{"windows", `C:\ProgramData\\app`},
		{"windows", `C:\ProgramData\app:`},
		{"windows", `C:\ProgramData\app & calc`},
		{"windows", `C:\ProgramData\app\powershell.exe`},
		{"windows", `C:\ProgramData\app\private`},
		{"windows", `C:\Windows\System32`},
	} {
		if isAllowedConfigDirectoryForOS(tc.path, tc.goos) {
			t.Errorf("allowed unsafe %s directory %q", tc.goos, tc.path)
		}
	}
	badDirectory := "/etc/ssh/../shadow"
	if runtime.GOOS == "windows" {
		badDirectory = `C:\ProgramData\app\..\secret`
	}
	if AllowedProbe("config_audit", map[string]any{
		"target": "sshd", "pattern": "PermitRootLogin", "directory": badDirectory,
	}) {
		t.Fatalf("legacy config_audit accepted unsupported directory %q", badDirectory)
	}
	if AllowedProbe("config_audit", map[string]any{
		"target": "sshd", "pattern": "PermitRootLogin", "directory": 42,
	}) {
		t.Fatal("config_audit accepted non-string directory")
	}
}
