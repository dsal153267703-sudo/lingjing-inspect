package collector

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"

	"sentinel-inspect/agent/internal/diskscan"
	"sentinel-inspect/agent/internal/procutil"
)

type middlewareBinarySpec struct {
	canonicalName string
	ecosystem     string
	args          []string
	preferGoInfo  bool
}

// allowlistedMiddlewareBinaries maps lowercase executable basenames (without .exe)
// to strictly read-only version flags. Callers can never supply arbitrary paths or flags.
var allowlistedMiddlewareBinaries = map[string]middlewareBinarySpec{
	"nginx":             {canonicalName: "nginx", ecosystem: "middleware", args: []string{"-v"}},
	"openresty":         {canonicalName: "openresty", ecosystem: "middleware", args: []string{"-v"}},
	"httpd":             {canonicalName: "apache-httpd", ecosystem: "middleware", args: []string{"-v"}},
	"apache2":           {canonicalName: "apache-httpd", ecosystem: "middleware", args: []string{"-v"}},
	"haproxy":           {canonicalName: "haproxy", ecosystem: "middleware", args: []string{"-v"}},
	"caddy":             {canonicalName: "caddy", ecosystem: "middleware", args: []string{"version"}, preferGoInfo: true},
	"traefik":           {canonicalName: "traefik", ecosystem: "middleware", args: []string{"version"}, preferGoInfo: true},
	"envoy":             {canonicalName: "envoy", ecosystem: "middleware", args: []string{"--version"}},
	"redis-server":      {canonicalName: "redis", ecosystem: "database", args: []string{"--version"}},
	"memcached":         {canonicalName: "memcached", ecosystem: "database", args: []string{"-V"}},
	"mysqld":            {canonicalName: "mysql", ecosystem: "database", args: []string{"--version"}},
	"mariadbd":          {canonicalName: "mariadb", ecosystem: "database", args: []string{"--version"}},
	"postgres":          {canonicalName: "postgresql", ecosystem: "database", args: []string{"--version"}},
	"mongod":            {canonicalName: "mongodb", ecosystem: "database", args: []string{"--version"}},
	"clickhouse-server": {canonicalName: "clickhouse", ecosystem: "database", args: []string{"--version"}},
	"etcd":              {canonicalName: "etcd", ecosystem: "middleware", args: []string{"--version"}, preferGoInfo: true},
	"minio":             {canonicalName: "minio", ecosystem: "middleware", args: []string{"--version"}, preferGoInfo: true},
	"consul":            {canonicalName: "consul", ecosystem: "middleware", args: []string{"version"}, preferGoInfo: true},
	"prometheus":        {canonicalName: "prometheus", ecosystem: "middleware", args: []string{"--version"}, preferGoInfo: true},
	"grafana-server":    {canonicalName: "grafana", ecosystem: "middleware", args: []string{"-v"}, preferGoInfo: true},
	"grafana":           {canonicalName: "grafana", ecosystem: "middleware", args: []string{"-v"}, preferGoInfo: true},
	"dockerd":           {canonicalName: "docker", ecosystem: "runtime", args: []string{"--version"}, preferGoInfo: true},
	"docker":            {canonicalName: "docker", ecosystem: "runtime", args: []string{"--version"}, preferGoInfo: true},
	"containerd":        {canonicalName: "containerd", ecosystem: "runtime", args: []string{"--version"}, preferGoInfo: true},
	"kubelet":           {canonicalName: "kubernetes", ecosystem: "runtime", args: []string{"--version"}, preferGoInfo: true},
	"sshd":              {canonicalName: "openssh", ecosystem: "security_lib", args: []string{"-V"}},
	"openssl":           {canonicalName: "openssl", ecosystem: "security_lib", args: []string{"version"}},
	"java":              {canonicalName: "java", ecosystem: "runtime", args: []string{"-version"}},
	"python3":           {canonicalName: "python", ecosystem: "runtime", args: []string{"--version"}},
	"python":            {canonicalName: "python", ecosystem: "runtime", args: []string{"--version"}},
	"node":              {canonicalName: "nodejs", ecosystem: "runtime", args: []string{"--version"}},
	"php":               {canonicalName: "php", ecosystem: "runtime", args: []string{"-v"}},
	"php-fpm":           {canonicalName: "php", ecosystem: "runtime", args: []string{"-v"}},
	"ruby":              {canonicalName: "ruby", ecosystem: "runtime", args: []string{"--version"}},
	"go":                {canonicalName: "go", ecosystem: "runtime", args: []string{"version"}},
	"dotnet":            {canonicalName: "dotnet", ecosystem: "runtime", args: []string{"--version"}},
	"git":               {canonicalName: "git", ecosystem: "runtime", args: []string{"--version"}},
	"curl":              {canonicalName: "curl", ecosystem: "security_lib", args: []string{"--version"}},
	"sudo":              {canonicalName: "sudo", ecosystem: "security_lib", args: []string{"--version"}},
}

var (
	reNginxVer      = regexp.MustCompile(`(?i)(?:nginx|openresty)/([0-9]+(?:\.[0-9]+){1,3}(?:[.-][A-Za-z0-9]+)?)`)
	reApacheVer     = regexp.MustCompile(`(?i)Apache/([0-9]+(?:\.[0-9]+){1,3})`)
	reOpenSSHVer    = regexp.MustCompile(`(?i)OpenSSH[_-]([0-9]+(?:\.[0-9]+)+(?:p[0-9]+)?)`)
	reOpenSSLVer    = regexp.MustCompile(`(?i)OpenSSL\s+([0-9]+(?:\.[0-9]+){1,3}[a-z]?(?:-[A-Za-z0-9]+)?)`)
	reRedisVer      = regexp.MustCompile(`(?i)\bv=([0-9]+(?:\.[0-9]+){1,3})`)
	reMariaDBVer    = regexp.MustCompile(`(?i)([0-9]+(?:\.[0-9]+){1,3})-MariaDB`)
	reMySQLVer      = regexp.MustCompile(`(?i)\bVer\s+([0-9]+(?:\.[0-9]+){1,3})`)
	reJavaVer       = regexp.MustCompile(`(?i)(?:version\s+"|openjdk\s+|java\s+)([0-9]+(?:\.[0-9._+-]+)?)`)
	reGoVer         = regexp.MustCompile(`\bgo([0-9]+(?:\.[0-9]+){1,2})\b`)
	reSemverGeneric = regexp.MustCompile(`\bv?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[._-][A-Za-z0-9]+)?)\b`)
	reKernelLinux   = regexp.MustCompile(`Linux version\s+([0-9]+(?:\.[0-9]+)+(?:[._-][A-Za-z0-9.+-]+)?)`)
	reTomcatVer     = regexp.MustCompile(`(?i)Apache Tomcat(?:/|\s+Version\s+)([0-9]+(?:\.[0-9]+){1,3})`)
	reWebLogicVer   = regexp.MustCompile(`(?i)version="([0-9]+(?:\.[0-9]+){1,3})"`)
	reTongWebVer    = regexp.MustCompile(`(?i)(?:TongWeb|version)[=:\s"]+([0-9]+(?:\.[0-9]+){1,3})`)
	reGlibcVer      = regexp.MustCompile(`(?i)(?:GNU libc|GLIBC)[^0-9]*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
)

func sanitizeField(value string, maxLen int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(value) {
		if unicode.IsControl(r) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// ParseMiddlewareVersionOutput extracts a clean canonical product name and version
// from standard read-only version output of middlewares, databases, and runtimes.
func ParseMiddlewareVersionOutput(defaultName, output string) (string, string) {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return defaultName, ""
	}
	firstLines := trimmed
	if len(firstLines) > 2048 {
		firstLines = firstLines[:2048]
	}
	name := defaultName
	lower := strings.ToLower(firstLines)

	// OpenResty reports "nginx version: openresty/1.25.3.1" even when invoked as nginx.
	if name == "nginx" && strings.Contains(lower, "openresty/") {
		name = "openresty"
	}
	if name == "mysql" && strings.Contains(lower, "mariadb") {
		name = "mariadb"
	}

	switch name {
	case "nginx", "openresty":
		if m := reNginxVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	case "apache-httpd":
		if m := reApacheVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	case "openssh":
		if m := reOpenSSHVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	case "openssl":
		if m := reOpenSSLVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	case "redis":
		if m := reRedisVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	case "mariadb":
		if m := reMariaDBVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	case "mysql":
		if m := reMySQLVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	case "java":
		if m := reJavaVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	case "go":
		if m := reGoVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	case "glibc":
		if m := reGlibcVer.FindStringSubmatch(firstLines); len(m) > 1 {
			return name, sanitizeField(m[1], 128)
		}
	}
	if m := reSemverGeneric.FindStringSubmatch(firstLines); len(m) > 1 {
		return name, sanitizeField(m[1], 128)
	}
	return name, ""
}

func runBoundedVersionCmd(ctx context.Context, bin string, args ...string) string {
	// SBOM collection is not a license to launch arbitrary host programs as
	// the privileged Agent. Custom/PATH binaries remain file-only candidates.
	if !procutil.TrustedVersionBinary(bin) {
		return ""
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, bin, args...)
	procutil.ConfigureSilent(cmd)
	cmd.Env = procutil.TrustedVersionEnvironment()
	cmd.Dir = procutil.TrustedVersionWorkDir()
	var buf bytes.Buffer
	limited := &cappedWriter{w: &buf, limit: 64 << 10}
	cmd.Stdout = limited
	cmd.Stderr = limited
	_ = cmd.Run() // Some tools (e.g., sshd -V) write version to stderr and exit non-zero.
	return buf.String()
}

type cappedWriter struct {
	w     *bytes.Buffer
	limit int
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if c.w.Len() < c.limit {
		take := min(len(p), c.limit-c.w.Len())
		_, _ = c.w.Write(p[:take])
	}
	return len(p), nil
}

func normalizeBinBase(path string) string {
	base := strings.ToLower(filepath.Base(path))
	base = strings.TrimSuffix(base, ".exe")
	return base
}

func goBuildInfoVersion(bin string) (string, string) {
	bi, err := buildinfo.ReadFile(bin)
	if err != nil || bi == nil {
		return "", ""
	}
	mainVer := strings.TrimPrefix(strings.TrimSpace(bi.Main.Version), "v")
	if mainVer == "(devel)" {
		mainVer = ""
	}
	goVer := strings.TrimPrefix(strings.TrimSpace(bi.GoVersion), "go")
	return sanitizeField(mainVer, 128), sanitizeField(goVer, 64)
}

func standardMiddlewareBinPaths() []string {
	if runtime.GOOS == "windows" {
		var candidates []string
		pf := os.Getenv("ProgramFiles")
		pf86 := os.Getenv("ProgramFiles(x86)")
		fixed := []string{
			`C:\nginx\nginx.exe`,
			`C:\openresty\nginx.exe`,
			`C:\Apache24\bin\httpd.exe`,
			`C:\Redis\redis-server.exe`,
		}
		candidates = append(candidates, fixed...)
		for _, root := range []string{pf, pf86} {
			if root == "" {
				continue
			}
			candidates = append(candidates,
				filepath.Join(root, "nginx", "nginx.exe"),
				filepath.Join(root, "OpenSSH", "sshd.exe"),
				filepath.Join(root, "Git", "cmd", "git.exe"),
				filepath.Join(root, "nodejs", "node.exe"),
				filepath.Join(root, "dotnet", "dotnet.exe"),
				filepath.Join(root, "Docker", "Docker", "resources", "bin", "docker.exe"),
				filepath.Join(root, "Redis", "redis-server.exe"),
				filepath.Join(root, "OpenSSL-Win64", "bin", "openssl.exe"),
			)
		}
		for _, name := range []string{"java.exe", "python.exe", "python3.exe", "node.exe", "php.exe", "go.exe", "dotnet.exe", "nginx.exe", "httpd.exe", "redis-server.exe", "mysqld.exe", "postgres.exe", "mongod.exe", "openssl.exe", "git.exe", "curl.exe", "docker.exe"} {
			if found, err := exec.LookPath(name); err == nil {
				candidates = append(candidates, found)
			}
		}
		return candidates
	}

	var candidates []string
	fixedDirs := []string{
		"/usr/sbin", "/usr/bin", "/sbin", "/bin",
		"/usr/local/sbin", "/usr/local/bin",
		"/usr/local/nginx/sbin",
		"/usr/local/openresty/nginx/sbin",
		"/usr/local/openresty/bin",
		"/usr/local/apache2/bin",
		"/usr/local/redis/bin",
		"/usr/local/mysql/bin",
		"/usr/local/go/bin",
	}
	for _, dir := range fixedDirs {
		for base := range allowlistedMiddlewareBinaries {
			p := filepath.Join(dir, base)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
				candidates = append(candidates, p)
			}
		}
	}
	// Check common /opt/<product>/{bin,sbin}/<binary> shallowly (depth 2).
	if optEntries, err := os.ReadDir("/opt"); err == nil {
		for i, entry := range optEntries {
			if i >= 200 || !entry.IsDir() {
				break
			}
			baseDir := filepath.Join("/opt", entry.Name())
			for _, sub := range []string{"sbin", "bin", ""} {
				dir := baseDir
				if sub != "" {
					dir = filepath.Join(baseDir, sub)
				}
				for binName := range allowlistedMiddlewareBinaries {
					p := filepath.Join(dir, binName)
					if st, stErr := os.Stat(p); stErr == nil && st.Mode().IsRegular() {
						candidates = append(candidates, p)
					}
				}
			}
		}
	}
	return candidates
}

// inspectTomcatHome reads pure-data ServerInfo.properties (in lib/catalina.jar) or RELEASE-NOTES.
func inspectTomcatHome(home string) (string, string) {
	catalinaJar := filepath.Join(home, "lib", "catalina.jar")
	if ver := readTomcatVersionFromCatalinaJar(catalinaJar); ver != "" {
		return ver, catalinaJar
	}
	releaseNotes := filepath.Join(home, "RELEASE-NOTES")
	if data, err := readSmallRegularFile(releaseNotes, 64<<10); err == nil {
		if m := reTomcatVer.FindStringSubmatch(string(data)); len(m) > 1 {
			return sanitizeField(m[1], 128), releaseNotes
		}
	}
	return "", ""
}

func readTomcatVersionFromCatalinaJar(jarPath string) string {
	info, err := os.Lstat(jarPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 50<<20 {
		return ""
	}
	zr, err := zip.OpenReader(jarPath)
	if err != nil {
		return ""
	}
	defer zr.Close()
	if len(zr.File) > 20000 {
		return ""
	}
	for _, f := range zr.File {
		if f.Name != "org/apache/catalina/util/ServerInfo.properties" {
			continue
		}
		if f.UncompressedSize64 > 64<<10 {
			return ""
		}
		rc, err := f.Open()
		if err != nil {
			return ""
		}
		raw, _ := io.ReadAll(io.LimitReader(rc, 64<<10))
		_ = rc.Close()
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "server.number=") {
				return sanitizeField(strings.TrimPrefix(line, "server.number="), 128)
			}
			if strings.HasPrefix(line, "server.info=") {
				if m := reTomcatVer.FindStringSubmatch(line); len(m) > 1 {
					return sanitizeField(m[1], 128)
				}
			}
		}
	}
	return ""
}

func inspectJavaMiddlewareHomes(procs []RunningProcess, fullDiskHomes []string) []Component {
	var out []Component
	seenHomes := map[string]bool{}
	addHome := func(home string) {
		home = strings.TrimSpace(home)
		if home == "" {
			return
		}
		cleaned := filepath.Clean(home)
		if seenHomes[cleaned] {
			return
		}
		seenHomes[cleaned] = true
		if ver, path := inspectTomcatHome(cleaned); ver != "" {
			out = append(out, Component{
				Ecosystem:    "middleware",
				Name:         "apache-tomcat",
				Version:      ver,
				Architecture: runtime.GOARCH,
				InstallPath:  sanitizeField(path, 1024),
			})
		}
		// WebLogic registry.xml
		for _, regPath := range []string{filepath.Join(cleaned, "registry.xml"), filepath.Join(filepath.Dir(cleaned), "registry.xml")} {
			if data, err := readSmallRegularFile(regPath, 256<<10); err == nil && strings.Contains(string(data), "WebLogic") {
				if m := reWebLogicVer.FindStringSubmatch(string(data)); len(m) > 1 {
					out = append(out, Component{
						Ecosystem:    "middleware",
						Name:         "weblogic",
						Version:      sanitizeField(m[1], 128),
						Architecture: runtime.GOARCH,
						InstallPath:  sanitizeField(regPath, 1024),
					})
					break
				}
			}
		}
		// TongWeb / Apusic / Nacos / Elasticsearch / Kafka / ZooKeeper directory metadata
		lowerHome := strings.ToLower(cleaned)
		if strings.Contains(lowerHome, "tongweb") {
			for _, f := range []string{"version.txt", "VERSION", "conf/tongweb.xml"} {
				p := filepath.Join(cleaned, f)
				if data, err := readSmallRegularFile(p, 64<<10); err == nil {
					if m := reTongWebVer.FindStringSubmatch(string(data)); len(m) > 1 {
						out = append(out, Component{
							Ecosystem:    "middleware",
							Name:         "tongweb",
							Version:      sanitizeField(m[1], 128),
							Architecture: runtime.GOARCH,
							InstallPath:  sanitizeField(p, 1024),
						})
						break
					}
				}
			}
		}
		// Nacos / Elasticsearch / Kafka / RocketMQ / ActiveMQ / Jetty version jars in target/ or lib/
		for _, sub := range []string{"target", "lib", "libs"} {
			entries, err := os.ReadDir(filepath.Join(cleaned, sub))
			if err != nil {
				continue
			}
			for idx, ent := range entries {
				if idx >= 400 || ent.IsDir() {
					break
				}
				fname := ent.Name()
				if !strings.HasSuffix(strings.ToLower(fname), ".jar") {
					continue
				}
				fullPath := filepath.Join(cleaned, sub, fname)
				if name, ver := matchMiddlewareJarFilename(fname); name != "" && ver != "" {
					out = append(out, Component{
						Ecosystem:    "middleware",
						Name:         name,
						Version:      ver,
						Architecture: runtime.GOARCH,
						InstallPath:  sanitizeField(fullPath, 1024),
					})
				}
			}
		}
	}

	// Extract middleware homes from running Java processes.
	for _, p := range procs {
		for _, arg := range p.Args {
			for _, prefix := range []string{
				"-Dcatalina.home=", "-Dcatalina.base=", "-Djetty.home=", "-Djetty.base=",
				"-Dweblogic.home=", "-Dnacos.home=", "-Des.path.home=", "-Djboss.home.dir=",
				"-Dactivemq.home=", "-Drocketmq.home.dir=", "-Dtongweb.home=",
			} {
				if strings.HasPrefix(arg, prefix) {
					addHome(strings.TrimPrefix(arg, prefix))
				}
			}
		}
		if p.WorkDir != "" && strings.Contains(strings.ToLower(p.Name), "java") {
			addHome(p.WorkDir)
			addHome(filepath.Dir(p.WorkDir))
		}
	}

	// Include ALL Java middleware homes discovered across the entire local disk (every drive/mount,
	// arbitrary custom paths — zero hardcoded folder assumptions).
	for _, home := range fullDiskHomes {
		addHome(home)
	}
	return out
}

var middlewareJarPatterns = []struct {
	prefix string
	name   string
}{
	{"nacos-server-", "nacos"},
	{"elasticsearch-", "elasticsearch"},
	{"opensearch-", "opensearch"},
	{"kafka_", "kafka"},
	{"zookeeper-", "zookeeper"},
	{"activemq-broker-", "activemq"},
	{"rocketmq-broker-", "rocketmq"},
	{"jetty-server-", "jetty"},
	{"undertow-core-", "undertow"},
	{"wildfly-server-", "wildfly"},
}

func matchMiddlewareJarFilename(filename string) (string, string) {
	lower := strings.ToLower(filename)
	trimmed := strings.TrimSuffix(lower, ".jar")
	for _, rule := range middlewareJarPatterns {
		if !strings.HasPrefix(trimmed, rule.prefix) {
			continue
		}
		rest := strings.TrimPrefix(trimmed, rule.prefix)
		if rule.name == "kafka" {
			// kafka_2.13-3.6.1 -> take version after '-'
			if idx := strings.IndexByte(rest, '-'); idx >= 0 {
				rest = rest[idx+1:]
			}
		}
		if m := reSemverGeneric.FindStringSubmatch(rest); len(m) > 1 {
			return rule.name, sanitizeField(m[1], 128)
		}
	}
	return "", ""
}

func readSmallRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func collectWindowsIIS(ctx context.Context) []Component {
	if runtime.GOOS != "windows" {
		return nil
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		return nil
	}
	regExe := filepath.Join(root, "System32", "reg.exe")
	out := runBoundedVersionCmd(ctx, regExe, "query", `HKLM\SOFTWARE\Microsoft\InetStp`, "/v", "VersionString")
	if m := reSemverGeneric.FindStringSubmatch(out); len(m) > 1 {
		return []Component{{
			Ecosystem:    "middleware",
			Name:         "iis",
			Version:      sanitizeField(m[1], 128),
			Architecture: runtime.GOARCH,
			InstallPath:  `HKLM\SOFTWARE\Microsoft\InetStp`,
		}}
	}
	return nil
}

func collectMiddlewareAndRuntime(ctx context.Context) ([]Component, error) {
	procs := discoverRunningProcesses(ctx)
	candidatePaths := make([]string, 0, 64)
	seenPaths := map[string]bool{}
	addCandidate := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		cleaned := filepath.Clean(p)
		key := cleaned
		if runtime.GOOS == "windows" {
			key = strings.ToLower(cleaned)
		}
		if seenPaths[key] {
			return
		}
		if _, ok := allowlistedMiddlewareBinaries[normalizeBinBase(cleaned)]; !ok {
			return
		}
		seenPaths[key] = true
		candidatePaths = append(candidatePaths, cleaned)
	}

	// 1. Running process executables first (finds green/custom-compiled nginx, redis, tomcat, mysql, etc.).
	for _, proc := range procs {
		if proc.ExePath != "" {
			addCandidate(proc.ExePath)
		}
	}
	// 2. Well-known install locations + full-disk discovered middleware binaries (any custom path on any local drive/mount).
	for _, p := range standardMiddlewareBinPaths() {
		addCandidate(p)
	}
	idx := diskscan.BuildHostIndex(ctx, priorityDirsFromProcs(procs), 0)
	for _, p := range idx.MiddlewareBinaries {
		addCandidate(p)
	}

	var result []Component
	seenComp := map[string]bool{}
	addComp := func(c Component) {
		c.Name = sanitizeField(c.Name, 512)
		c.Version = sanitizeField(c.Version, 256)
		c.InstallPath = sanitizeField(c.InstallPath, 1024)
		if c.Name == "" || c.Version == "" {
			return
		}
		k := c.Ecosystem + "\x00" + strings.ToLower(c.Name) + "\x00" + c.Version + "\x00" + c.InstallPath
		if seenComp[k] {
			return
		}
		seenComp[k] = true
		result = append(result, c)
	}

	const maxExecProbes = 48
	execCount := 0
	for _, bin := range candidatePaths {
		if ctx.Err() != nil {
			break
		}
		spec := allowlistedMiddlewareBinaries[normalizeBinBase(bin)]
		name := spec.canonicalName
		version := ""
		if spec.preferGoInfo {
			if mainVer, _ := goBuildInfoVersion(bin); mainVer != "" {
				version = mainVer
			}
		}
		if version == "" && execCount < maxExecProbes {
			execCount++
			out := runBoundedVersionCmd(ctx, bin, spec.args...)
			name, version = ParseMiddlewareVersionOutput(spec.canonicalName, out)
		}
		if version != "" {
			addComp(Component{
				Ecosystem:    spec.ecosystem,
				Name:         name,
				Version:      version,
				Architecture: runtime.GOARCH,
				InstallPath:  bin,
			})
		}
	}

	// 3. Java middleware homes (running processes + full-disk discovered Tomcat, WebLogic, TongWeb, Nacos, ES, Kafka, etc.).
	for _, comp := range inspectJavaMiddlewareHomes(procs, idx.JavaMiddlewareHomes) {
		addComp(comp)
	}
	// 4. Windows IIS version.
	for _, comp := range collectWindowsIIS(ctx) {
		addComp(comp)
	}

	return result, nil
}

// ParseOSRelease parses Linux /etc/os-release content into structured distro components.
func ParseOSRelease(raw string) []Component {
	fields := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	id := sanitizeField(fields["ID"], 128)
	ver := sanitizeField(fields["VERSION_ID"], 128)
	if ver == "" {
		ver = sanitizeField(fields["VERSION"], 128)
	}
	if id == "" || ver == "" {
		return nil
	}
	return []Component{{
		Ecosystem:    "os_distro",
		Name:         strings.ToLower(id),
		Version:      ver,
		Architecture: runtime.GOARCH,
		InstallPath:  "/etc/os-release",
	}}
}

// ParseLinuxProcVersion extracts Linux kernel version from /proc/version.
func ParseLinuxProcVersion(raw string) []Component {
	if m := reKernelLinux.FindStringSubmatch(raw); len(m) > 1 {
		return []Component{{
			Ecosystem:    "os_kernel",
			Name:         "linux-kernel",
			Version:      sanitizeField(m[1], 128),
			Architecture: runtime.GOARCH,
			InstallPath:  "/proc/version",
		}}
	}
	return nil
}

func collectOSConfigBaseline(ctx context.Context) ([]Component, error) {
	var out []Component
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root != "" {
			regExe := filepath.Join(root, "System32", "reg.exe")
			raw := runBoundedVersionCmd(ctx, regExe, "query", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`)
			vals := parseRegKeyValues(raw)
			productName := vals["ProductName"]
			build := vals["CurrentBuildNumber"]
			if build == "" {
				build = vals["CurrentBuild"]
			}
			ubr := vals["UBR"]
			displayVer := vals["DisplayVersion"]
			ver := build
			if build != "" && ubr != "" {
				ver = "10.0." + build + "." + ubr
			} else if build != "" {
				ver = "10.0." + build
			} else if displayVer != "" {
				ver = displayVer
			}
			if productName != "" && ver != "" {
				out = append(out, Component{
					Ecosystem:    "os_distro",
					Name:         sanitizeField(productName, 256),
					Version:      sanitizeField(ver, 128),
					Architecture: runtime.GOARCH,
					InstallPath:  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
				})
			}
			// .NET Framework 4.x version
			ndpRaw := runBoundedVersionCmd(ctx, regExe, "query", `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`, "/v", "Version")
			if m := reSemverGeneric.FindStringSubmatch(ndpRaw); len(m) > 1 {
				out = append(out, Component{
					Ecosystem:    "runtime",
					Name:         "dotnet-framework",
					Version:      sanitizeField(m[1], 128),
					Architecture: runtime.GOARCH,
					InstallPath:  `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`,
				})
			}
		}
		out = append(out, collectWindowsIIS(ctx)...)
		return out, nil
	}

	if data, err := readSmallRegularFile("/etc/os-release", 64<<10); err == nil {
		out = append(out, ParseOSRelease(string(data))...)
	}
	if data, err := readSmallRegularFile("/proc/version", 64<<10); err == nil {
		out = append(out, ParseLinuxProcVersion(string(data))...)
	}
	// Core security libraries frequently targeted by CVE notices: glibc, openssl, openssh, sudo.
	for _, spec := range []struct {
		name string
		bin  string
		args []string
	}{
		{"glibc", "/usr/bin/ldd", []string{"--version"}},
		{"openssl", "/usr/bin/openssl", []string{"version"}},
		{"openssh", "/usr/sbin/sshd", []string{"-V"}},
		{"sudo", "/usr/bin/sudo", []string{"--version"}},
	} {
		if ctx.Err() != nil {
			break
		}
		raw := runBoundedVersionCmd(ctx, spec.bin, spec.args...)
		if _, ver := ParseMiddlewareVersionOutput(spec.name, raw); ver != "" {
			out = append(out, Component{
				Ecosystem:    "security_lib",
				Name:         spec.name,
				Version:      ver,
				Architecture: runtime.GOARCH,
				InstallPath:  spec.bin,
			})
		}
	}
	return out, nil
}

func parseRegKeyValues(raw string) map[string]string {
	res := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		if fields[1] == "REG_SZ" || fields[1] == "REG_EXPAND_SZ" {
			res[fields[0]] = strings.Join(fields[2:], " ")
		} else if fields[1] == "REG_DWORD" {
			val := strings.TrimPrefix(strings.ToLower(fields[2]), "0x")
			var n uint64
			for _, ch := range val {
				n <<= 4
				switch {
				case ch >= '0' && ch <= '9':
					n |= uint64(ch - '0')
				case ch >= 'a' && ch <= 'f':
					n |= uint64(ch - 'a' + 10)
				}
			}
			if len(val) > 0 {
				res[fields[0]] = uintToDec(n)
			}
		}
	}
	return res
}

func uintToDec(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
