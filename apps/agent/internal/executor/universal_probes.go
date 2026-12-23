package executor

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"sentinel-inspect/agent/internal/diskscan"
	"sentinel-inspect/agent/internal/procutil"
)

// InventorySearchFunc allows the collector package to plug into ExecuteProbe
// without creating a circular package dependency.
type InventorySearchFunc func(ctx context.Context, query string, includeKB bool) ([]byte, error)

var (
	invSearchMu sync.RWMutex
	invSearchFn InventorySearchFunc
)

// RegisterInventorySearch installs the collector-backed implementation of
// software_inventory_search.
func RegisterInventorySearch(fn InventorySearchFunc) {
	invSearchMu.Lock()
	invSearchFn = fn
	invSearchMu.Unlock()
}

// AllowedServiceAliases enumerates every cross-platform read-only service
// alias permitted by the service_version probe.
var AllowedServiceAliases = map[string]bool{
	"os": true, "kernel": true, "windows_kb": true,
	"nginx": true, "openresty": true, "apache2": true, "httpd": true,
	"tomcat": true, "iis": true, "jetty": true, "weblogic": true, "tongweb": true,
	"openssh": true, "sshd": true, "openssl": true, "glibc": true,
	"redis": true, "memcached": true, "mysql": true, "mariadb": true,
	"postgresql": true, "mongodb": true, "elasticsearch": true, "kafka": true,
	"rabbitmq": true, "nacos": true, "zookeeper": true, "etcd": true, "minio": true,
	"java": true, "python": true, "node": true, "php": true, "ruby": true,
	"go": true, "dotnet": true, "docker": true, "containerd": true, "kubelet": true,
	"haproxy": true, "caddy": true, "traefik": true, "grafana": true, "prometheus": true,
	"git": true, "curl": true, "sudo": true,
	// Live zero-downtime web/application framework aliases (inspected via live process introspection + disk SBOM)
	"spring-boot": true, "spring-framework": true, "struts2": true, "shiro": true,
	"fastjson": true, "log4j2": true, "jackson": true, "undertow": true, "druid": true, "mybatis": true,
	"django": true, "flask": true, "fastapi": true,
	"express": true, "nextjs": true, "nuxtjs": true, "vue": true, "react": true,
	"thinkphp": true, "laravel": true, "symfony": true, "wordpress": true,
	"aspnetcore": true, "gin": true,
}

var inventoryBackedServiceAliases = map[string]bool{
	"tomcat": true, "jetty": true, "weblogic": true, "tongweb": true,
	"nacos": true, "kafka": true, "zookeeper": true,
	"spring-boot": true, "spring-framework": true, "struts2": true, "shiro": true,
	"fastjson": true, "log4j2": true, "jackson": true, "undertow": true, "druid": true, "mybatis": true,
	"django": true, "flask": true, "fastapi": true,
	"express": true, "nextjs": true, "nuxtjs": true, "vue": true, "react": true,
	"thinkphp": true, "laravel": true, "symfony": true, "wordpress": true,
	"aspnetcore": true, "gin": true,
}

type serviceBinaryTemplate struct {
	names        []string
	args         []string
	fixedLinux   []string
	fixedWindows []string
	preferGoInfo bool
}

var serviceTemplates = map[string]serviceBinaryTemplate{
	"nginx":         {names: []string{"nginx"}, args: []string{"-v"}, fixedLinux: []string{"/usr/sbin/nginx", "/usr/local/nginx/sbin/nginx", "/usr/local/openresty/nginx/sbin/nginx"}, fixedWindows: []string{`C:\nginx\nginx.exe`}},
	"openresty":     {names: []string{"openresty", "nginx"}, args: []string{"-v"}, fixedLinux: []string{"/usr/local/openresty/bin/openresty", "/usr/local/openresty/nginx/sbin/nginx", "/usr/bin/openresty"}, fixedWindows: []string{`C:\openresty\nginx.exe`}},
	"apache2":       {names: []string{"apache2", "httpd"}, args: []string{"-v"}, fixedLinux: []string{"/usr/sbin/apache2", "/usr/sbin/httpd", "/usr/local/apache2/bin/httpd"}, fixedWindows: []string{`C:\Apache24\bin\httpd.exe`}},
	"httpd":         {names: []string{"httpd", "apache2"}, args: []string{"-v"}, fixedLinux: []string{"/usr/sbin/httpd", "/usr/sbin/apache2", "/usr/local/apache2/bin/httpd"}, fixedWindows: []string{`C:\Apache24\bin\httpd.exe`}},
	"openssh":       {names: []string{"sshd"}, args: []string{"-V"}, fixedLinux: []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"}, fixedWindows: []string{`C:\Windows\System32\OpenSSH\sshd.exe`}},
	"sshd":          {names: []string{"sshd"}, args: []string{"-V"}, fixedLinux: []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"}, fixedWindows: []string{`C:\Windows\System32\OpenSSH\sshd.exe`}},
	"openssl":       {names: []string{"openssl"}, args: []string{"version"}, fixedLinux: []string{"/usr/bin/openssl", "/usr/local/bin/openssl"}},
	"glibc":         {names: []string{"ldd"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/ldd"}},
	"redis":         {names: []string{"redis-server"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/redis-server", "/usr/local/bin/redis-server", "/usr/local/redis/bin/redis-server"}, fixedWindows: []string{`C:\Redis\redis-server.exe`}},
	"memcached":     {names: []string{"memcached"}, args: []string{"-V"}, fixedLinux: []string{"/usr/bin/memcached", "/usr/local/bin/memcached"}},
	"mysql":         {names: []string{"mysqld", "mariadbd"}, args: []string{"--version"}, fixedLinux: []string{"/usr/sbin/mysqld", "/usr/bin/mysqld", "/usr/local/mysql/bin/mysqld"}},
	"mariadb":       {names: []string{"mariadbd", "mysqld"}, args: []string{"--version"}, fixedLinux: []string{"/usr/sbin/mariadbd", "/usr/sbin/mysqld"}},
	"postgresql":    {names: []string{"postgres"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/postgres", "/usr/local/pgsql/bin/postgres"}},
	"mongodb":       {names: []string{"mongod"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/mongod", "/usr/local/bin/mongod"}},
	"haproxy":       {names: []string{"haproxy"}, args: []string{"-v"}, fixedLinux: []string{"/usr/sbin/haproxy", "/usr/local/sbin/haproxy"}},
	"caddy":         {names: []string{"caddy"}, args: []string{"version"}, fixedLinux: []string{"/usr/bin/caddy", "/usr/local/bin/caddy"}, preferGoInfo: true},
	"traefik":       {names: []string{"traefik"}, args: []string{"version"}, fixedLinux: []string{"/usr/bin/traefik", "/usr/local/bin/traefik"}, preferGoInfo: true},
	"etcd":          {names: []string{"etcd"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/etcd", "/usr/local/bin/etcd"}, preferGoInfo: true},
	"minio":         {names: []string{"minio"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/minio", "/usr/local/bin/minio"}, preferGoInfo: true},
	"grafana":       {names: []string{"grafana-server", "grafana"}, args: []string{"-v"}, fixedLinux: []string{"/usr/sbin/grafana-server", "/usr/bin/grafana"}, preferGoInfo: true},
	"prometheus":    {names: []string{"prometheus"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/prometheus", "/usr/local/bin/prometheus"}, preferGoInfo: true},
	"java":          {names: []string{"java"}, args: []string{"-version"}, fixedLinux: []string{"/usr/bin/java", "/usr/local/bin/java"}},
	"python":        {names: []string{"python3", "python"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/python3", "/usr/local/bin/python3"}},
	"node":          {names: []string{"node"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/node", "/usr/local/bin/node"}},
	"php":           {names: []string{"php", "php-fpm"}, args: []string{"-v"}, fixedLinux: []string{"/usr/bin/php", "/usr/sbin/php-fpm"}},
	"ruby":          {names: []string{"ruby"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/ruby", "/usr/local/bin/ruby"}},
	"go":            {names: []string{"go"}, args: []string{"version"}, fixedLinux: []string{"/usr/local/go/bin/go", "/usr/bin/go"}},
	"dotnet":        {names: []string{"dotnet"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/dotnet", "/usr/local/bin/dotnet"}},
	"docker":        {names: []string{"docker", "dockerd"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/docker", "/usr/bin/dockerd"}, preferGoInfo: true},
	"containerd":    {names: []string{"containerd"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/containerd", "/usr/local/bin/containerd"}, preferGoInfo: true},
	"kubelet":       {names: []string{"kubelet"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/kubelet", "/usr/local/bin/kubelet"}, preferGoInfo: true},
	"git":           {names: []string{"git"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/git"}},
	"curl":          {names: []string{"curl"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/curl"}},
	"sudo":          {names: []string{"sudo"}, args: []string{"--version"}, fixedLinux: []string{"/usr/bin/sudo"}},
	"rabbitmq":      {names: []string{"rabbitmqctl"}, args: []string{"version"}, fixedLinux: []string{"/usr/sbin/rabbitmqctl", "/usr/bin/rabbitmqctl"}},
	"elasticsearch": {names: []string{"elasticsearch"}, args: []string{"--version"}, fixedLinux: []string{"/usr/share/elasticsearch/bin/elasticsearch"}},
}

var (
	reKBNumber      = regexp.MustCompile(`(?i)\bKB[0-9]{6,8}\b`)
	reSafeFilename  = regexp.MustCompile(`^[A-Za-z0-9._*? -]{1,128}$`)
	reConfigTarget  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	allowedRootKeys = map[string]bool{
		"full_disk": true,
		"webroot":   true, "opt": true, "usr_local": true, "app": true,
		"etc": true, "java_libs": true, "running_apps": true, "program_files": true,
	}
)

// IsDeniedSecretPath blocks any attempt to read credentials, private keys, shadow files,
// or OS secret hives via config_audit or file_indicator_check.
func IsDeniedSecretPath(path string) bool {
	return diskscan.IsDeniedSecretPath(path)
}

func isValidConfigTarget(target string) bool {
	if !reConfigTarget.MatchString(target) {
		return false
	}
	if strings.Contains(target, "..") || strings.ContainsAny(target, `/\`) {
		return false
	}
	if IsDeniedSecretPath(target) {
		return false
	}
	return true
}

func isValidFilenameGlob(pattern string) bool {
	if !reSafeFilename.MatchString(pattern) {
		return false
	}
	if strings.Contains(pattern, "..") || strings.ContainsAny(pattern, `/\`) {
		return false
	}
	if IsDeniedSecretPath(pattern) {
		return false
	}
	_, err := filepath.Match(strings.ToLower(pattern), "sample.txt")
	return err == nil
}

// QueryWindowsHotfixes reads installed Windows KB hotfix identifiers from the
// read-only Component Based Servicing registry via System32 reg.exe (zero PowerShell).
func QueryWindowsHotfixes(ctx context.Context, timeoutMS int) ([]string, error) {
	if runtime.GOOS != "windows" {
		return nil, nil
	}
	root := os.Getenv("SystemRoot")
	if root == "" || !filepath.IsAbs(root) {
		return nil, errors.New("Windows system directory unavailable")
	}
	regExe := filepath.Join(root, "System32", "reg.exe")
	out, err := runFixedProbeAllowNonZero(ctx, timeoutMS, regExe, "query", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var kbs []string
	for _, match := range reKBNumber.FindAllString(string(out), -1) {
		kb := strings.ToUpper(match)
		if !seen[kb] {
			seen[kb] = true
			kbs = append(kbs, kb)
		}
	}
	return kbs, nil
}

func runFixedProbeAllowNonZero(ctx context.Context, timeoutMS int, binary string, args ...string) ([]byte, error) {
	// A fixed argument is not a read-only guarantee when the executable itself
	// is supplied by a lower-privilege application directory or PATH. Never
	// execute such a file as the privileged Agent, even for `--version`.
	if !procutil.TrustedVersionBinary(binary) {
		return nil, errors.New("service binary is not trusted for execution")
	}
	probeCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, binary, args...)
	procutil.ConfigureSilent(cmd)
	cmd.Env = procutil.TrustedVersionEnvironment()
	cmd.Dir = procutil.TrustedVersionWorkDir()
	var stdout, stderr limitedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	if probeCtx.Err() != nil {
		return nil, probeCtx.Err()
	}
	if stdout.exceeded || stderr.exceeded || len(stdout.bytes)+len(stderr.bytes) > MaxOutput {
		return nil, errors.New("probe output exceeds 1 MiB")
	}
	combined := append(stdout.bytes, stderr.bytes...)
	if runErr != nil && len(bytes.TrimSpace(combined)) == 0 {
		return nil, runErr
	}
	return combined, nil
}

func findRunningBinaryByNames(ctx context.Context, names []string) string {
	want := map[string]bool{}
	for _, n := range names {
		want[strings.ToLower(n)] = true
		want[strings.ToLower(n)+".exe"] = true
	}
	if runtime.GOOS == "windows" {
		raw, err := listWindowsProcesses(ctx)
		if err != nil {
			return ""
		}
		var procs []struct {
			Name           string `json:"Name"`
			ExecutablePath string `json:"ExecutablePath"`
		}
		if json.Unmarshal(raw, &procs) != nil {
			return ""
		}
		for _, p := range procs {
			if p.ExecutablePath != "" && want[strings.ToLower(filepath.Base(p.ExecutablePath))] {
				return p.ExecutablePath
			}
		}
		return ""
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ""
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		if _, convErr := strconv.Atoi(ent.Name()); convErr != nil {
			continue
		}
		exe, linkErr := os.Readlink(filepath.Join("/proc", ent.Name(), "exe"))
		if linkErr != nil {
			continue
		}
		if strings.HasSuffix(exe, " (deleted)") {
			continue
		}
		if want[strings.ToLower(filepath.Base(exe))] {
			procInfo, procErr := os.Stat(filepath.Join("/proc", ent.Name(), "exe"))
			fileInfo, fileErr := os.Stat(exe)
			if procErr != nil || fileErr != nil || !os.SameFile(procInfo, fileInfo) {
				continue
			}
			return exe
		}
	}
	return ""
}

func executeServiceVersionProbe(ctx context.Context, alias string, timeoutMS int) ([]byte, error) {
	if alias == "os" {
		return Execute(ctx, "readonly_cmd", "os-version", timeoutMS)
	}
	if alias == "kernel" {
		if runtime.GOOS == "windows" {
			return Execute(ctx, "readonly_cmd", "os-version", timeoutMS)
		}
		return readBoundedFile(ctx, "/proc/version")
	}
	if alias == "windows_kb" {
		if runtime.GOOS != "windows" {
			return []byte(`{"service":"windows_kb","installedKbs":[],"note":"non-windows host"}`), nil
		}
		kbs, err := QueryWindowsHotfixes(ctx, timeoutMS)
		if err != nil {
			return nil, err
		}
		return json.Marshal(map[string]any{"service": "windows_kb", "count": len(kbs), "installedKbs": kbs})
	}
	if alias == "iis" {
		if runtime.GOOS != "windows" {
			return []byte("iis: not applicable on non-windows host\n"), nil
		}
		root := os.Getenv("SystemRoot")
		if root == "" {
			return nil, errors.New("Windows system directory unavailable")
		}
		return runFixedProbeAllowNonZero(ctx, timeoutMS, filepath.Join(root, "System32", "reg.exe"), "query", `HKLM\SOFTWARE\Microsoft\InetStp`, "/v", "VersionString")
	}
	if inventoryBackedServiceAliases[alias] {
		invSearchMu.RLock()
		fn := invSearchFn
		invSearchMu.RUnlock()
		if fn != nil {
			return fn(ctx, alias, false)
		}
		return []byte(alias + ": not detected\n"), nil
	}

	spec, ok := serviceTemplates[alias]
	if !ok {
		return nil, errors.New("unsupported service_version alias")
	}
	// Only a live executable can support a running-version probe. A stopped
	// binary on disk belongs in the inventory as an artifact, not a runtime
	// compliance verdict. Custom or application-writable binaries are never
	// executed with Agent privileges.
	bin := findRunningBinaryByNames(ctx, spec.names)
	if bin == "" {
		return []byte(alias + ": version unassessed; no verified live executable\n"), nil
	}
	if !procutil.TrustedVersionBinary(bin) {
		return []byte(alias + ": version unassessed; live executable is outside trusted system scope\n"), nil
	}
	if spec.preferGoInfo {
		if bi, err := buildinfo.ReadFile(bin); err == nil && bi != nil && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return []byte(alias + " " + bi.Main.Version + " (" + bin + ")\n"), nil
		}
	}
	out, err := runFixedProbeAllowNonZero(ctx, timeoutMS, bin, spec.args...)
	if err != nil {
		return nil, err
	}
	return redactProbeLines(append([]byte("path: "+bin+"\n"), out...)), nil
}

func configPresetPaths(target string) ([]string, string) {
	if runtime.GOOS == "windows" {
		switch target {
		case "iis":
			return []string{`C:\Windows\System32\inetsrv\config\applicationHost.config`}, ""
		case "nginx":
			return []string{`C:\nginx\conf\nginx.conf`, `C:\openresty\nginx\conf\nginx.conf`}, "nginx.conf"
		case "apache", "apache2", "httpd":
			return []string{`C:\Apache24\conf\httpd.conf`}, "httpd.conf"
		case "redis":
			return []string{`C:\Redis\redis.windows.conf`, `C:\Redis\redis.conf`}, "redis.conf"
		case "tomcat":
			return nil, "server.xml"
		case "spring", "springboot":
			return nil, "application.yml"
		case "mysql":
			return []string{`C:\ProgramData\MySQL\MySQL Server 8.0\my.ini`}, "my.ini"
		default:
			return nil, target
		}
	}
	switch target {
	case "sshd", "openssh", "sshd-config":
		return []string{"/etc/ssh/sshd_config"}, "sshd_config"
	case "nginx", "nginx-conf":
		return []string{"/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/openresty/nginx/conf/nginx.conf"}, "nginx.conf"
	case "apache", "apache2", "httpd":
		return []string{"/etc/httpd/conf/httpd.conf", "/etc/apache2/apache2.conf", "/usr/local/apache2/conf/httpd.conf"}, "httpd.conf"
	case "redis":
		return []string{"/etc/redis/redis.conf", "/etc/redis.conf", "/usr/local/redis/redis.conf"}, "redis.conf"
	case "mysql", "mariadb":
		return []string{"/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/mysql/mysql.conf.d/mysqld.cnf"}, "my.cnf"
	case "postgresql":
		return []string{"/etc/postgresql/postgresql.conf", "/var/lib/pgsql/data/postgresql.conf"}, "postgresql.conf"
	case "tomcat":
		return []string{"/etc/tomcat/server.xml", "/etc/tomcat9/server.xml", "/opt/tomcat/conf/server.xml"}, "server.xml"
	case "spring", "springboot":
		return nil, "application.yml"
	case "docker":
		return []string{"/etc/docker/daemon.json"}, "daemon.json"
	case "sysctl", "sysctl-conf":
		return []string{"/etc/sysctl.conf"}, "sysctl.conf"
	case "login_defs":
		return []string{"/etc/login.defs"}, "login.defs"
	case "pam":
		return []string{"/etc/pam.d/system-auth", "/etc/pam.d/common-password", "/etc/pam.d/sshd"}, ""
	case "os_release", "os-release":
		return []string{"/etc/os-release"}, ""
	case "kernel", "proc-version":
		return []string{"/proc/version"}, ""
	default:
		return []string{filepath.Join("/etc", target)}, target
	}
}

func approvedConfigSearchRoots() []string {
	if runtime.GOOS == "windows" {
		roots := []string{
			`C:\nginx\conf`, `C:\Apache24\conf`, `C:\ProgramData`,
			`D:\nginx\conf`, `D:\Apache24\conf`, `D:\app`, `D:\apps`, `D:\services`,
			`E:\app`, `E:\apps`, `E:\services`,
		}
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			roots = append(roots, pf)
		}
		return roots
	}
	return []string{"/etc", "/usr/local", "/opt", "/srv", "/app", "/data", "/var/www"}
}

func resolveIndicatorRoots(ctx context.Context, rootAlias string) []string {
	if rootAlias == "full_disk" {
		roots, _ := diskscan.LocalDiskRoots()
		return roots
	}
	if runtime.GOOS == "windows" {
		switch rootAlias {
		case "webroot":
			return []string{`C:\inetpub\wwwroot`, `C:\nginx\html`, `C:\xampp\htdocs`, `D:\wwwroot`, `D:\nginx\html`, `E:\wwwroot`}
		case "opt", "usr_local":
			return []string{`C:\nginx`, `C:\Apache24`, `C:\Redis`, `C:\opt`, `D:\nginx`, `D:\tomcat`, `D:\Apache24`, `D:\Redis`, `D:\opt`, `E:\opt`}
		case "app":
			return []string{`C:\app`, `C:\apps`, `C:\services`, `D:\app`, `D:\apps`, `D:\services`, `D:\data`, `E:\app`, `E:\apps`, `E:\services`, `F:\app`, `F:\apps`}
		case "etc":
			return []string{`C:\Windows\System32\inetsrv\config`, `C:\ProgramData`}
		case "java_libs", "program_files":
			var r []string
			if pf := os.Getenv("ProgramFiles"); pf != "" {
				r = append(r, pf)
			}
			if pf86 := os.Getenv("ProgramFiles(x86)"); pf86 != "" {
				r = append(r, pf86)
			}
			r = append(r, `D:\app`, `D:\apps`, `D:\tomcat`, `E:\app`, `E:\apps`)
			return r
		case "running_apps":
			return discoverRunningAppDirs(ctx)
		}
		return nil
	}
	switch rootAlias {
	case "webroot":
		return []string{"/var/www", "/usr/share/nginx/html", "/srv/www", "/data/www", "/opt/www"}
	case "opt":
		return []string{"/opt"}
	case "usr_local":
		return []string{"/usr/local"}
	case "app":
		return []string{"/app", "/apps", "/srv", "/data", "/home"}
	case "etc":
		return []string{"/etc"}
	case "java_libs":
		return []string{"/usr/share/java", "/opt", "/usr/local", "/app", "/srv", "/data"}
	case "running_apps":
		return discoverRunningAppDirs(ctx)
	case "program_files":
		return []string{"/opt", "/usr/local", "/app", "/data"}
	}
	return nil
}

func extractJvmPropertyDir(cmdline, prefix string) string {
	idx := strings.Index(cmdline, prefix)
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(cmdline[idx+len(prefix):])
	if rest == "" {
		return ""
	}
	if rest[0] == '"' {
		end := strings.IndexByte(rest[1:], '"')
		if end > 0 {
			return rest[1 : 1+end]
		}
		return ""
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func discoverRunningAppDirs(ctx context.Context) []string {
	seen := map[string]bool{}
	var dirs []string
	add := func(d string) {
		if d == "" || d == "/" || d == `C:\` || d == `D:\` || d == `E:\` || d == `F:\` {
			return
		}
		c := filepath.Clean(d)
		if seen[c] || IsDeniedSecretPath(c) {
			return
		}
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			seen[c] = true
			dirs = append(dirs, c)
		}
	}
	if runtime.GOOS == "windows" {
		if raw, err := listWindowsProcesses(ctx); err == nil {
			var procs []struct {
				ExecutablePath string `json:"ExecutablePath"`
				CommandLine    string `json:"CommandLine"`
			}
			if json.Unmarshal(raw, &procs) == nil {
				for _, p := range procs {
					if p.ExecutablePath != "" {
						d := filepath.Dir(p.ExecutablePath)
						lower := strings.ToLower(d)
						if !strings.HasPrefix(lower, `c:\windows\`) {
							add(d)
						}
					}
					if jar := extractJarArgFromCmdline(p.CommandLine); jar != "" && filepath.IsAbs(jar) {
						add(filepath.Dir(jar))
					}
					for _, prop := range []string{"-Dcatalina.base=", "-Dcatalina.home="} {
						if dir := extractJvmPropertyDir(p.CommandLine, prop); dir != "" && filepath.IsAbs(dir) {
							add(dir)
						}
					}
				}
			}
		}
		return dirs
	}
	if entries, err := os.ReadDir("/proc"); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() || len(dirs) >= 64 {
				continue
			}
			if _, convErr := strconv.Atoi(ent.Name()); convErr != nil {
				continue
			}
			if cwd, linkErr := os.Readlink(filepath.Join("/proc", ent.Name(), "cwd")); linkErr == nil {
				add(cwd)
			}
			if exe, linkErr := os.Readlink(filepath.Join("/proc", ent.Name(), "exe")); linkErr == nil {
				exeDir := filepath.Dir(strings.TrimSuffix(exe, " (deleted)"))
				if exeDir != "/usr/bin" && exeDir != "/bin" && exeDir != "/usr/sbin" && exeDir != "/sbin" {
					add(exeDir)
				}
			}
			if raw, rErr := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline")); rErr == nil && len(raw) > 0 {
				cmdStr := strings.ReplaceAll(string(raw), "\x00", " ")
				if jar := extractJarArgFromCmdline(cmdStr); jar != "" && filepath.IsAbs(jar) {
					add(filepath.Dir(jar))
				}
				for _, prop := range []string{"-Dcatalina.base=", "-Dcatalina.home="} {
					if dir := extractJvmPropertyDir(cmdStr, prop); dir != "" && filepath.IsAbs(dir) {
						add(dir)
					}
				}
			}
		}
	}
	return dirs
}

func readSafeConfigContent(path string, maxBytes int64) ([]byte, error) {
	if IsDeniedSecretPath(path) {
		return nil, errors.New("access to secret or credential file is denied")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		real, rErr := filepath.EvalSymlinks(path)
		if rErr != nil || IsDeniedSecretPath(real) {
			return nil, errors.New("symlink target is denied")
		}
		info, err = os.Stat(real)
		if err != nil {
			return nil, err
		}
		path = real
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.New("file is not a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func executeConfigAuditProbe(ctx context.Context, params map[string]any) ([]byte, error) {
	target := params["target"].(string)
	re := regexp.MustCompile(params["pattern"].(string))
	expect := "report_only"
	if v, ok := params["expect"].(string); ok && v != "" {
		expect = v
	}

	presetPaths, filename := configPresetPaths(target)
	files := make([]string, 0, 16)
	seen := map[string]bool{}
	discoveryTruncated := false
	addFile := func(p string) {
		cleaned := filepath.Clean(p)
		if seen[cleaned] || IsDeniedSecretPath(cleaned) || len(files) >= 64 {
			return
		}
		if st, err := os.Stat(cleaned); err == nil && st.Mode().IsRegular() {
			seen[cleaned] = true
			files = append(files, cleaned)
		}
	}
	for _, p := range presetPaths {
		addFile(p)
	}
	// Full-disk silent config discovery: ALWAYS supplement presets with running-app & full-disk
	// matches so custom-installed middleware configs (e.g. /u01/gw/nginx.conf, G:\app\server.xml)
	// are audited alongside default system paths.
	var cachedIdx *diskscan.HostIndex
	if filename != "" && len(files) < 64 {
		runningDirs := discoverRunningAppDirs(ctx)
		cachedIdx = diskscan.BuildHostIndex(ctx, runningDirs, 0)
		discoveryTruncated = cachedIdx.Stats.Truncated
		lowerName := strings.ToLower(filename)
		for _, p := range cachedIdx.ConfigFilesByBase[lowerName] {
			addFile(p)
		}
		// If filename is a custom target not in the pre-indexed config set and not yet found, run direct full-disk walk.
		if len(files) == 0 {
			var foundMu sync.Mutex
			walkStats := diskscan.WalkFullDisk(ctx, diskscan.WalkOptions{
				PriorityRoots:   runningDirs,
				MaxDepth:        24,
				MaxEntries:      2500000,
				SkipNodeModules: true,
				SkipHiddenDirs:  false,
				OnFile: func(path string, d os.DirEntry) bool {
					if strings.EqualFold(d.Name(), filename) {
						foundMu.Lock()
						addFile(path)
						done := len(files) >= 64
						foundMu.Unlock()
						if done {
							return false
						}
					}
					return true
				},
			})
			discoveryTruncated = discoveryTruncated || walkStats.Truncated
		}
	}

	type fileFinding struct {
		Path         string   `json:"path"`
		MatchedLines []string `json:"matchedLines"`
	}
	findings := make([]fileFinding, 0, len(files))
	totalMatches := 0
	checkedSources := 0
	readErrors := 0
	for _, fpath := range files {
		if ctx.Err() != nil {
			break
		}
		content, err := readSafeConfigContent(fpath, 512<<10)
		if err != nil {
			readErrors++
			continue
		}
		checkedSources++
		matchedRaw := matchingProbeLines(content, re)
		lines := []string{}
		sc := bufio.NewScanner(bytes.NewReader(matchedRaw))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" {
				if len(line) > 300 {
					line = line[:300]
				}
				lines = append(lines, line)
				if len(lines) >= 20 {
					break
				}
			}
		}
		totalMatches += len(lines)
		findings = append(findings, fileFinding{Path: fpath, MatchedLines: lines})
	}

	// Also audit embedded Spring Boot / Java configs inside BOTH running and full-disk discovered Fat JARs (BOOT-INF/classes/*).
	if isJavaConfigTarget(filename) && checkedSources < 64 {
		seenJars := map[string]bool{}
		jarCandidates := make([]string, 0, 32)
		for _, jp := range discoverRunningJavaJars(ctx) {
			c := filepath.Clean(jp)
			if !seenJars[c] {
				seenJars[c] = true
				jarCandidates = append(jarCandidates, c)
			}
		}
		if cachedIdx == nil {
			cachedIdx = diskscan.BuildHostIndex(ctx, discoverRunningAppDirs(ctx), 0)
			discoveryTruncated = discoveryTruncated || cachedIdx.Stats.Truncated
		}
		for _, jp := range cachedIdx.JarArchives {
			if len(jarCandidates) >= 32 {
				break
			}
			c := filepath.Clean(jp)
			if !seenJars[c] {
				seenJars[c] = true
				jarCandidates = append(jarCandidates, c)
			}
		}
		for _, jarPath := range jarCandidates {
			if ctx.Err() != nil || checkedSources >= 64 {
				break
			}
			for _, embedded := range readConfigInsideFatJar(jarPath, filename, re) {
				checkedSources++
				totalMatches += len(embedded.lines)
				findings = append(findings, fileFinding{Path: embedded.path, MatchedLines: embedded.lines})
				if checkedSources >= 64 {
					break
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	incomplete := discoveryTruncated || readErrors > 0 || len(files) >= 64

	status := "observed"
	if incomplete {
		if expect == "must_not_match" && totalMatches > 0 {
			status = "non_compliant"
		} else {
			status = "incomplete"
		}
	} else if checkedSources == 0 {
		status = "not_found"
	} else if expect == "must_match" {
		if totalMatches > 0 {
			status = "compliant"
		} else {
			status = "non_compliant"
		}
	} else if expect == "must_not_match" {
		if totalMatches == 0 {
			status = "compliant"
		} else {
			status = "non_compliant"
		}
	}
	return json.Marshal(map[string]any{
		"probe":        "config_audit",
		"target":       target,
		"expect":       expect,
		"status":       status,
		"complete":     !incomplete,
		"filesChecked": checkedSources,
		"readErrors":   readErrors,
		"totalMatches": totalMatches,
		"findings":     findings,
	})
}

type embeddedConfigMatch struct {
	path  string
	lines []string
}

func isJavaConfigTarget(filename string) bool {
	lower := strings.ToLower(filename)
	switch lower {
	case "application.yml", "application.yaml", "application.properties",
		"application-prod.yml", "application-prod.yaml", "application-prod.properties",
		"bootstrap.yml", "bootstrap.yaml", "bootstrap.properties",
		"logback-spring.xml", "logback.xml", "log4j2.xml", "log4j2-spring.xml":
		return true
	}
	return false
}

func splitQuotedCmdline(cmd string) []string {
	var args []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(cmd) && len(args) < 64; i++ {
		ch := cmd[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			inQuote = ch
			continue
		}
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 && len(args) < 64 {
		args = append(args, cur.String())
	}
	return args
}

func extractJarArgFromCmdline(cmdline string) string {
	if cmdline == "" || cmdline == "<redacted>" {
		return ""
	}
	fields := splitQuotedCmdline(cmdline)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "-jar" {
			return strings.Trim(fields[i+1], `"'`)
		}
	}
	return ""
}

func discoverRunningJavaJars(ctx context.Context) []string {
	seen := map[string]bool{}
	var jars []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		low := strings.ToLower(p)
		if !strings.HasSuffix(low, ".jar") && !strings.HasSuffix(low, ".war") {
			return
		}
		cleaned := filepath.Clean(p)
		if seen[cleaned] || IsDeniedSecretPath(cleaned) || len(jars) >= 8 {
			return
		}
		if st, err := os.Lstat(cleaned); err == nil && st.Mode().IsRegular() && st.Size() <= 512<<20 {
			seen[cleaned] = true
			jars = append(jars, cleaned)
		}
	}
	if runtime.GOOS == "windows" {
		if raw, err := listWindowsProcesses(ctx); err == nil {
			var procs []struct {
				Name        string `json:"Name"`
				CommandLine string `json:"CommandLine"`
			}
			if json.Unmarshal(raw, &procs) == nil {
				for _, p := range procs {
					if strings.Contains(strings.ToLower(p.Name), "java") {
						if jar := extractJarArgFromCmdline(p.CommandLine); jar != "" {
							add(jar)
						}
					}
				}
			}
		}
		return jars
	}
	if entries, err := os.ReadDir("/proc"); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() || len(jars) >= 8 {
				continue
			}
			if _, convErr := strconv.Atoi(ent.Name()); convErr != nil {
				continue
			}
			raw, rErr := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
			if rErr != nil || len(raw) == 0 {
				continue
			}
			parts := bytes.Split(raw, []byte{0})
			cwd, _ := os.Readlink(filepath.Join("/proc", ent.Name(), "cwd"))
			for i := 0; i < len(parts)-1; i++ {
				if string(parts[i]) == "-jar" {
					candidate := string(parts[i+1])
					if !filepath.IsAbs(candidate) && cwd != "" {
						candidate = filepath.Join(cwd, candidate)
					}
					add(candidate)
					break
				}
			}
		}
	}
	return jars
}

// readConfigInsideFatJar inspects BOOT-INF/classes/<filename>, WEB-INF/classes/<filename>,
// or root <filename> inside a bounded Fat JAR with strict secret redaction.
func readConfigInsideFatJar(jarPath, filename string, re *regexp.Regexp) []embeddedConfigMatch {
	if IsDeniedSecretPath(jarPath) || IsDeniedSecretPath(filename) {
		return nil
	}
	info, err := os.Lstat(jarPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 512<<20 {
		return nil
	}
	f, err := os.Open(jarPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil
	}
	wantLower := strings.ToLower(filename)
	candidates := map[string]bool{
		wantLower:                       true,
		"boot-inf/classes/" + wantLower: true,
		"web-inf/classes/" + wantLower:  true,
	}
	// If querying application.yml, also check application.properties & application.yaml inside the Fat JAR.
	if wantLower == "application.yml" {
		for _, alt := range []string{"application.yaml", "application.properties"} {
			candidates[alt] = true
			candidates["boot-inf/classes/"+alt] = true
			candidates["web-inf/classes/"+alt] = true
		}
	}
	const maxJarEntries = 150000
	var results []embeddedConfigMatch
	for idx, entry := range zr.File {
		if idx >= maxJarEntries || len(results) >= 4 {
			break
		}
		if !candidates[strings.ToLower(entry.Name)] || entry.UncompressedSize64 > 512<<10 {
			continue
		}
		rc, oErr := entry.Open()
		if oErr != nil {
			continue
		}
		raw, rErr := io.ReadAll(io.LimitReader(rc, 512<<10))
		_ = rc.Close()
		if rErr != nil {
			continue
		}
		matchedRaw := matchingProbeLines(raw, re)
		lines := []string{}
		sc := bufio.NewScanner(bytes.NewReader(matchedRaw))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" {
				if len(line) > 300 {
					line = line[:300]
				}
				lines = append(lines, line)
				if len(lines) >= 20 {
					break
				}
			}
		}
		results = append(results, embeddedConfigMatch{
			path:  jarPath + "!" + entry.Name,
			lines: lines,
		})
	}
	return results
}

func executeFileIndicatorProbe(ctx context.Context, params map[string]any) ([]byte, error) {
	rootAlias := params["root"].(string)
	glob := strings.ToLower(params["filename"].(string))
	var contentRe *regexp.Regexp
	if pat, ok := params["contentPattern"].(string); ok && pat != "" {
		contentRe = regexp.MustCompile(pat)
	}
	isFullDisk := rootAlias == "full_disk"
	isRunningOnly := rootAlias == "running_apps"
	maxDepth := 24
	if isRunningOnly {
		maxDepth = 12
	}
	if d, ok := probeDepth(params["maxDepth"]); ok {
		maxDepth = d
	}

	type indicatorHit struct {
		Path          string   `json:"path"`
		Size          int64    `json:"size"`
		MatchedLines  []string `json:"matchedLines,omitempty"`
		JarComponents []string `json:"jarComponents,omitempty"`
	}
	hits := make([]indicatorHit, 0, 16)
	var hitsMu sync.Mutex
	const maxHits = 100

	skipNodeModules := !strings.HasSuffix(glob, ".js") && !strings.HasSuffix(glob, ".json") &&
		!strings.HasSuffix(glob, ".ts") && !strings.HasSuffix(glob, ".mjs") && !strings.HasSuffix(glob, ".cjs")

	walkOpts := diskscan.WalkOptions{
		MaxDepth:        maxDepth,
		MaxEntries:      50000,
		SkipNodeModules: skipNodeModules,
		SkipHiddenDirs:  false,
		OnFile: func(path string, d os.DirEntry) bool {
			matched, _ := filepath.Match(glob, strings.ToLower(d.Name()))
			if !matched {
				return true
			}
			info, statErr := d.Info()
			if statErr != nil || !info.Mode().IsRegular() {
				return true
			}
			hit := indicatorHit{Path: path, Size: info.Size()}
			if contentRe != nil {
				raw, rErr := readSafeConfigContent(path, 512<<10)
				if rErr != nil || bytes.IndexByte(raw, 0) >= 0 {
					return true
				}
				matchedRaw := matchingProbeLines(raw, contentRe)
				if len(bytes.TrimSpace(matchedRaw)) == 0 {
					return true
				}
				sc := bufio.NewScanner(bytes.NewReader(matchedRaw))
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if line != "" {
						if len(line) > 256 {
							line = line[:256]
						}
						hit.MatchedLines = append(hit.MatchedLines, line)
						if len(hit.MatchedLines) >= 10 {
							break
						}
					}
				}
			} else if strings.HasSuffix(strings.ToLower(d.Name()), ".jar") || strings.HasSuffix(strings.ToLower(d.Name()), ".war") {
				hit.JarComponents = quickInspectJarTitle(path)
			}
			hitsMu.Lock()
			if len(hits) < maxHits {
				hits = append(hits, hit)
			}
			full := len(hits) >= maxHits
			hitsMu.Unlock()
			return !full
		},
	}
	if isFullDisk {
		walkOpts.PriorityRoots = discoverRunningAppDirs(ctx)
		walkOpts.MaxEntries = 2500000
	} else if isRunningOnly {
		walkOpts.ExplicitRoots = discoverRunningAppDirs(ctx)
		walkOpts.MaxEntries = 500000
	} else {
		// Even for legacy alias roots (webroot/opt/app/...), prioritize those directories
		// first AND still sweep the entire local disk so custom enterprise paths are never missed.
		prio := append(resolveIndicatorRoots(ctx, rootAlias), discoverRunningAppDirs(ctx)...)
		walkOpts.PriorityRoots = prio
		walkOpts.MaxEntries = 2500000
	}

	stats := diskscan.WalkFullDisk(ctx, walkOpts)
	scanMode := "full_disk_prioritized"
	if isFullDisk {
		scanMode = "full_disk"
	} else if isRunningOnly {
		scanMode = "running_apps"
	}
	return json.Marshal(map[string]any{
		"probe":        "file_indicator_check",
		"root":         rootAlias,
		"scanMode":     scanMode,
		"rootsScanned": stats.RootsScanned,
		"filename":     params["filename"].(string),
		"scanned":      stats.EntriesVisited,
		"truncated":    stats.Truncated,
		"elapsedMs":    stats.ElapsedMs,
		"matchCount":   len(hits),
		"matches":      hits,
	})
}

func quickInspectJarTitle(path string) []string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 512<<20 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(label string) {
		if label == "" || seen[label] || len(out) >= 20 {
			return
		}
		seen[label] = true
		out = append(out, label)
	}
	const maxJarEntries = 150000
	for idx, f := range zr.File {
		if idx >= maxJarEntries {
			break
		}
		lower := strings.ToLower(f.Name)
		if lower == "meta-inf/manifest.mf" && f.UncompressedSize64 <= 128<<10 {
			if rc, err := f.Open(); err == nil {
				raw, _ := io.ReadAll(io.LimitReader(rc, 128<<10))
				_ = rc.Close()
				sc := bufio.NewScanner(bytes.NewReader(raw))
				for sc.Scan() {
					k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
					if ok && strings.EqualFold(strings.TrimSpace(k), "Spring-Boot-Version") {
						add("spring-boot@" + strings.TrimSpace(v))
					}
				}
			}
			continue
		}
		if strings.HasSuffix(lower, "/pom.properties") && f.UncompressedSize64 <= 32<<10 {
			if rc, err := f.Open(); err == nil {
				raw, _ := io.ReadAll(io.LimitReader(rc, 32<<10))
				_ = rc.Close()
				var art, ver string
				sc := bufio.NewScanner(bytes.NewReader(raw))
				for sc.Scan() {
					k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
					if ok && strings.TrimSpace(k) == "artifactId" {
						art = strings.TrimSpace(v)
					}
					if ok && strings.TrimSpace(k) == "version" {
						ver = strings.TrimSpace(v)
					}
				}
				if art != "" && ver != "" {
					add(art + "@" + ver)
				}
			}
			continue
		}
		if (strings.HasPrefix(lower, "boot-inf/lib/") || strings.HasPrefix(lower, "web-inf/lib/")) && strings.HasSuffix(lower, ".jar") {
			add(filepath.Base(f.Name))
		}
	}
	return out
}

func probeDepth(value any) (int, bool) {
	switch number := value.(type) {
	case int:
		return number, number >= 1 && number <= 32
	case float64:
		d := int(number)
		return d, number == float64(d) && d >= 1 && d <= 32
	default:
		return 0, false
	}
}

func isPublicBindLine(line, goos string) bool {
	fields := strings.Fields(line)
	var local string
	if goos == "windows" {
		if len(fields) < 4 {
			return false
		}
		local = fields[1]
	} else {
		if len(fields) < 5 {
			return false
		}
		local = fields[4]
	}
	return strings.HasPrefix(local, "0.0.0.0:") ||
		strings.HasPrefix(local, "[::]:") ||
		strings.HasPrefix(local, "*:") ||
		strings.HasPrefix(local, ":::")
}
