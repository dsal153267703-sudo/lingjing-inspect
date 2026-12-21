// Package executor contains the only command and file readers reachable from
// readonly_probe and internal SBOM collectors. A wire frame names a fixed probe, never an executable,
// argument, path, shell fragment or host.
package executor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"sentinel-inspect/agent/internal/procutil"
)

const MaxOutput = 1 << 20

type command struct {
	executable string
	args       []string
}

var linuxCommands = map[string]command{
	"os-version":      {"/usr/bin/uname", []string{"-srmo"}},
	"rpm-packages":    {"/usr/bin/rpm", []string{"-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"}},
	"dpkg-packages":   {"/usr/bin/dpkg-query", []string{"-W", "-f=${binary:Package}\t${Version}\t${Architecture}\n"}},
	"python-packages": {"/usr/bin/python3", []string{"-m", "pip", "list", "--format=json"}},
	"npm-global":      {"/usr/bin/npm", []string{"list", "--global", "--json", "--depth=0"}},
	"listening-ports": {"/usr/bin/ss", []string{"-lntupH"}},
}
var windowsCommands = map[string]command{
	"os-version":      {"ver", nil}, // handled below by explicit registry query
	"uninstall-64":    {"reg.exe", []string{"query", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "/s"}},
	"uninstall-32":    {"reg.exe", []string{"query", `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "/s"}},
	"service-list":    {"sc.exe", []string{"query", "state=", "all"}},
	"listening-ports": {"netstat.exe", []string{"-ano"}},
}
var linuxFiles = map[string]string{
	"os-release":   "/etc/os-release",
	"dpkg-status":  "/var/lib/dpkg/status",
	"proc-version": "/proc/version",
}

// Allowed reports whether a check type and template pair can be dispatched on
// this OS. It is deliberately independent of the host's installed software.
func Allowed(checkType, templateID string) bool {
	switch checkType {
	case "readonly_cmd":
		if runtime.GOOS == "windows" {
			_, ok := windowsCommands[templateID]
			return ok
		}
		_, ok := linuxCommands[templateID]
		return ok
	case "file_read":
		if runtime.GOOS != "linux" {
			return false
		}
		_, ok := linuxFiles[templateID]
		return ok
	case "reg_query":
		_, ok := windowsCommands[templateID]
		return runtime.GOOS == "windows" && ok && strings.HasPrefix(templateID, "uninstall-")
	case "port_probe":
		return templateID == "listening-ports"
	default:
		return false
	}
}

// Execute enforces both a deadline and a byte ceiling. Windows commands are
// resolved under System32; Linux commands use immutable template arguments
// and absolute executable paths. There is no shell or arbitrary TCP dial.
func Execute(ctx context.Context, checkType, templateID string, timeoutMS int) ([]byte, error) {
	if !Allowed(checkType, templateID) {
		return nil, errors.New("unapproved read-only check template")
	}
	if timeoutMS < 1 || timeoutMS > 300000 {
		return nil, errors.New("invalid check timeout")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	if checkType == "file_read" {
		return readBoundedFile(ctx, linuxFiles[templateID])
	}
	var spec command
	if runtime.GOOS == "windows" {
		spec = windowsCommands[templateID]
		root := os.Getenv("SystemRoot")
		if root == "" || !filepath.IsAbs(root) {
			return nil, errors.New("Windows system directory unavailable")
		}
		if templateID == "os-version" {
			spec = command{"reg.exe", []string{"query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "/v", "ProductName"}}
		}
		spec.executable = filepath.Join(root, "System32", spec.executable)
	} else {
		spec = linuxCommands[templateID]
		spec.executable = resolveTrustedLinuxBinary(spec.executable)
	}
	cmd := exec.CommandContext(ctx, spec.executable, spec.args...)
	procutil.ConfigureSilent(cmd)
	// A private memory buffer is enough for one bounded response. Stderr is not
	// returned because it can include host paths or service details.
	var output limitedBuffer
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("read-only template %s failed: %w", templateID, err)
	}
	if output.exceeded {
		return nil, errors.New("check output exceeds 1 MiB")
	}
	return output.bytes, nil
}

type limitedBuffer struct {
	bytes    []byte
	exceeded bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	prior := len(b.bytes)
	if len(b.bytes) < MaxOutput {
		take := min(n, MaxOutput-len(b.bytes))
		b.bytes = append(b.bytes, p[:take]...)
	}
	if prior+n > MaxOutput {
		b.exceeded = true
	}
	return n, nil
}

func readBoundedFile(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	if path == "/etc/os-release" && real != "/etc/os-release" && real != "/usr/lib/os-release" {
		return nil, errors.New("os-release resolves outside approved files")
	}
	if path != "/etc/os-release" && real != path {
		return nil, errors.New("approved path is a symlink")
	}
	f, err := os.Open(real)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("approved path is not a regular file")
	}
	if fi.Size() > MaxOutput {
		return nil, errors.New("check output exceeds 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxOutput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxOutput {
		return nil, errors.New("check output exceeds 1 MiB")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

// resolveTrustedLinuxBinary resolves a fixed read-only system binary across
// standard distro locations (/usr/bin, /bin, /usr/sbin, /sbin) without ever
// consulting untrusted PATH entries, covering KylinOS, CentOS, Debian and Ubuntu.
func resolveTrustedLinuxBinary(preferred string) string {
	if st, err := os.Stat(preferred); err == nil && st.Mode().IsRegular() {
		return preferred
	}
	base := filepath.Base(preferred)
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		candidate := filepath.Join(dir, base)
		if st, err := os.Stat(candidate); err == nil && st.Mode().IsRegular() {
			return candidate
		}
	}
	return preferred
}
