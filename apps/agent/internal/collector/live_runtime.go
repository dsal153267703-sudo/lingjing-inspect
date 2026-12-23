package collector

import (
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// LiveFrameworkMatch augments a discovered SBOM component with zero-downtime
// process provenance. An archive or metadata file associated with a live PID
// is still only a candidate for the classes actually loaded in that process.
type LiveFrameworkMatch struct {
	Ecosystem               string `json:"Ecosystem"`
	Name                    string `json:"Name"`
	Version                 string `json:"Version"`
	Architecture            string `json:"Architecture,omitempty"`
	InstallPath             string `json:"InstallPath,omitempty"`
	RuntimeStatus           string `json:"RuntimeStatus"` // "running_artifact": process-associated on-disk metadata, not proof of loaded classes
	PID                     int    `json:"PID,omitempty"`
	ProcessName             string `json:"ProcessName,omitempty"`
	EvidenceSource          string `json:"EvidenceSource,omitempty"`
	ProcessIdentityVerified bool   `json:"ProcessIdentityVerified,omitempty"`
}

// safeRuntimeEnvKeys strictly allowlists ONLY non-secret runtime/install-home
// path environment variables. Credentials, API keys, tokens, and database URLs
// are never retained or emitted.
var safeRuntimeEnvKeys = map[string]bool{
	"CATALINA_HOME":          true,
	"CATALINA_BASE":          true,
	"JAVA_HOME":              true,
	"VIRTUAL_ENV":            true,
	"CONDA_PREFIX":           true,
	"PYTHONPATH":             true,
	"NODE_PATH":              true,
	"DOTNET_ROOT":            true,
	"PHPRC":                  true,
	"SPRING_CONFIG_LOCATION": true,
	"WEBROOT":                true,
	"NACOS_HOME":             true,
	"JETTY_HOME":             true,
	"WL_HOME":                true,
	"MW_HOME":                true,
	"TONGWEB_HOME":           true,
	"APP_HOME":               true,
}

var (
	reThinkPHPVersion = regexp.MustCompile(`(?i)(?:const\s+VERSION\s*=\s*|define\s*\(\s*['"]THINK_VERSION['"]\s*,\s*)['"]([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[._-][A-Za-z0-9]+)?)['"]`)
	reLaravelVersion  = regexp.MustCompile(`const\s+VERSION\s*=\s*['"]([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[._-][A-Za-z0-9]+)?)['"]`)
	reYiiVersion      = regexp.MustCompile(`function\s+getVersion\s*\(\s*\)\s*\{[^}]{0,160}return\s+['"]([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[._-][A-Za-z0-9]+)?)['"]`)
	reCIVersion       = regexp.MustCompile(`(?:const\s+CI_VERSION\s*=\s*|define\s*\(\s*['"]CI_VERSION['"]\s*,\s*)['"]([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[._-][A-Za-z0-9]+)?)['"]`)
	rePoetryKV        = regexp.MustCompile(`^\s*(name|version)\s*=\s*["']([^"']+)["']`)
	rePyprojectInline = regexp.MustCompile(`^\s*["']?([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|===)\s*([0-9A-Za-z.+!_-]+)["']?`)
	rePyprojectPoetry = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]+)\s*=\s*["']\^?~?=?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[._-][A-Za-z0-9]+)?)["']`)
	rePnpmPkgKey      = regexp.MustCompile(`^\s{2,4}['"]?/?(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)@([0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9._-]+)?)`)
	reYarnHeader      = regexp.MustCompile(`^"?(@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?)@`)
	reYarnVersion     = regexp.MustCompile(`^\s+version[:\s]+"?([0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9._-]+)?)"?`)
	reWebrootConf     = regexp.MustCompile(`(?im)^\s*(?:root|DocumentRoot)\s+["']?([^;"'\r\n]+)["']?`)
)

func isInspectableMappedArtifact(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasSuffix(lower, ".jar") ||
		strings.HasSuffix(lower, ".war") ||
		strings.HasSuffix(lower, ".ear") ||
		strings.HasSuffix(lower, ".whl") ||
		strings.HasSuffix(lower, ".dll")
}

// ParseSafeRuntimeEnv parses NUL-delimited process environ bytes and returns ONLY
// allowlisted non-secret runtime-home path variables.
func ParseSafeRuntimeEnv(raw []byte) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	if len(raw) > 64<<10 {
		raw = raw[:64<<10]
	}
	out := map[string]string{}
	for _, entry := range bytes.Split(raw, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		k, v, ok := strings.Cut(string(entry), "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if !safeRuntimeEnvKeys[key] {
			continue
		}
		val := sanitizeField(v, 1024)
		if val == "" {
			continue
		}
		out[key] = val
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ParseProcMapsJARs extracts unique, non-deleted absolute paths to loaded
// .jar/.war/.ear/.whl/.dll files from Linux/Kylin /proc/<pid>/maps output.
func ParseProcMapsJARs(r io.Reader) []string {
	if r == nil {
		return nil
	}
	sc := bufio.NewScanner(io.LimitReader(r, 2<<20))
	sc.Buffer(make([]byte, 0, 64<<10), 256<<10)
	seen := map[string]bool{}
	var out []string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, '/')
		if idx < 0 {
			continue
		}
		candidate := strings.TrimSpace(line[idx:])
		if strings.HasSuffix(candidate, " (deleted)") {
			continue
		}
		if !isInspectableMappedArtifact(candidate) {
			continue
		}
		cleaned := filepath.Clean(candidate)
		if !seen[cleaned] {
			seen[cleaned] = true
			out = append(out, cleaned)
			if len(out) >= 256 {
				break
			}
		}
	}
	return out
}

// ParseIISApplicationHostConfig reads IIS applicationHost.config in strictly
// read-only mode to resolve physicalPaths served by a running w3wp.exe AppPool.
func ParseIISApplicationHostConfig(r io.Reader, poolName string) []string {
	if r == nil {
		return nil
	}
	type iisVDir struct {
		PhysicalPath string `xml:"physicalPath,attr"`
	}
	type iisApp struct {
		ApplicationPool string    `xml:"applicationPool,attr"`
		VDirs           []iisVDir `xml:"virtualDirectory"`
	}
	type iisSite struct {
		Apps []iisApp `xml:"application"`
	}
	type iisConfig struct {
		Sites []iisSite `xml:"system.applicationHost>sites>site"`
	}
	data, err := io.ReadAll(io.LimitReader(r, 4<<20))
	if err != nil {
		return nil
	}
	var cfg iisConfig
	if err := xml.Unmarshal(data, &cfg); err != nil {
		return nil
	}
	wantPool := strings.ToLower(strings.TrimSpace(poolName))
	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = "C:"
	}
	seen := map[string]bool{}
	var out []string
	for _, site := range cfg.Sites {
		for _, app := range site.Apps {
			if wantPool != "" && strings.ToLower(strings.TrimSpace(app.ApplicationPool)) != wantPool {
				continue
			}
			for _, vd := range app.VDirs {
				p := strings.TrimSpace(vd.PhysicalPath)
				if p == "" {
					continue
				}
				p = strings.ReplaceAll(p, "%SystemDrive%", sysDrive)
				p = strings.ReplaceAll(p, "%SYSTEMDRIVE%", sysDrive)
				cleaned := filepath.Clean(p)
				key := strings.ToLower(cleaned)
				if !seen[key] {
					seen[key] = true
					out = append(out, cleaned)
				}
			}
		}
	}
	return out
}

func resolveIISAppPoolPaths(poolName string) []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	cfgPath := filepath.Join(root, "System32", "inetsrv", "config", "applicationHost.config")
	data, err := readSmallRegularFile(cfgPath, 4<<20)
	if err != nil {
		return nil
	}
	return ParseIISApplicationHostConfig(bytes.NewReader(data), poolName)
}

// InferAppWorkDirs extracts candidate live application directories from a
// running process's command-line arguments across Java, Python, Node, .NET, PHP,
// and Windows IIS (w3wp.exe) without ever invoking or stopping the service.
func InferAppWorkDirs(name string, args []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		cleaned := filepath.Clean(dir)
		key := strings.ToLower(cleaned)
		if !seen[key] {
			seen[key] = true
			out = append(out, cleaned)
		}
	}
	lowerName := strings.ToLower(name)
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "" {
			continue
		}
		// Java -jar / -cp / -D<home>
		if arg == "-jar" && i+1 < len(args) {
			jarPath := strings.TrimSpace(args[i+1])
			if isAbsOrDrivePath(jarPath) {
				add(dirOfAnyPath(jarPath))
			}
			continue
		}
		for _, prop := range []string{"-Dcatalina.home=", "-Dcatalina.base=", "-Dnacos.home=", "-Djetty.home=", "-Dweblogic.home=", "-Dtongweb.home="} {
			if strings.HasPrefix(arg, prop) {
				add(strings.TrimPrefix(arg, prop))
			}
		}
		// IIS w3wp.exe -ap "<AppPoolName>"
		if strings.Contains(lowerName, "w3wp") && strings.EqualFold(arg, "-ap") && i+1 < len(args) {
			for _, p := range resolveIISAppPoolPaths(args[i+1]) {
				add(p)
			}
			continue
		}
		// Script / assembly entrypoints (skip argv[0])
		if i == 0 {
			continue
		}
		lowArg := strings.ToLower(arg)
		if isAbsOrDrivePath(arg) &&
			(strings.HasSuffix(lowArg, ".py") ||
				strings.HasSuffix(lowArg, ".js") ||
				strings.HasSuffix(lowArg, ".mjs") ||
				strings.HasSuffix(lowArg, ".cjs") ||
				strings.HasSuffix(lowArg, ".ts") ||
				strings.HasSuffix(lowArg, ".dll") ||
				strings.HasSuffix(lowArg, ".php")) {
			add(dirOfAnyPath(arg))
		}
	}
	return out
}

func isAbsOrDrivePath(p string) bool {
	if filepath.IsAbs(p) {
		return true
	}
	return len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func dirOfAnyPath(p string) string {
	idx := strings.LastIndexAny(p, `/\`)
	if idx <= 0 {
		return filepath.Dir(p)
	}
	return p[:idx]
}

// ParseComposerInstalledJSON parses PHP vendor/composer/installed.json in both
// Composer v1 (top-level JSON array) and Composer v2 ({"packages": [...]}) formats.
func ParseComposerInstalledJSON(r io.Reader, installPath string) ([]Component, error) {
	data, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil {
		return nil, err
	}
	type pkgRow struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var rows []pkgRow
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, err
		}
	} else {
		var wrapper struct {
			Packages []pkgRow `json:"packages"`
		}
		if err := json.Unmarshal(trimmed, &wrapper); err != nil {
			return nil, err
		}
		rows = wrapper.Packages
	}
	out := make([]Component, 0, len(rows))
	for _, pkg := range rows {
		if len(out) >= 5000 {
			break
		}
		name := sanitizeField(pkg.Name, 256)
		ver := strings.TrimPrefix(sanitizeField(pkg.Version, 128), "v")
		if name != "" && ver != "" {
			out = append(out, Component{
				Ecosystem:   "composer",
				Name:        name,
				Version:     ver,
				InstallPath: sanitizeField(installPath, 1024),
			})
		}
	}
	return out, nil
}

// ParsePHPFrameworkSourceVersion inspects well-known PHP framework version files
// read-only when composer.lock / installed.json is absent from a production deploy.
func ParsePHPFrameworkSourceVersion(dir string) []Component {
	var out []Component
	checks := []struct {
		rel  string
		name string
		re   *regexp.Regexp
	}{
		{rel: filepath.Join("vendor", "topthink", "framework", "src", "think", "App.php"), name: "thinkphp", re: reThinkPHPVersion},
		{rel: filepath.Join("vendor", "topthink", "framework", "base.php"), name: "thinkphp", re: reThinkPHPVersion},
		{rel: filepath.Join("thinkphp", "base.php"), name: "thinkphp", re: reThinkPHPVersion},
		{rel: filepath.Join("ThinkPHP", "ThinkPHP.php"), name: "thinkphp", re: reThinkPHPVersion},
		{rel: filepath.Join("vendor", "laravel", "framework", "src", "Illuminate", "Foundation", "Application.php"), name: "laravel", re: reLaravelVersion},
		{rel: filepath.Join("vendor", "yiisoft", "yii2", "BaseYii.php"), name: "yii2", re: reYiiVersion},
		{rel: filepath.Join("vendor", "codeigniter4", "framework", "system", "CodeIgniter.php"), name: "codeigniter", re: reCIVersion},
		{rel: filepath.Join("system", "core", "CodeIgniter.php"), name: "codeigniter", re: reCIVersion},
	}
	seen := map[string]bool{}
	for _, chk := range checks {
		full := filepath.Join(dir, chk.rel)
		data, err := readSmallRegularFile(full, 128<<10)
		if err != nil {
			continue
		}
		if m := chk.re.FindSubmatch(data); len(m) == 2 {
			ver := sanitizeField(string(m[1]), 128)
			if ver != "" && !seen[chk.name+"\x00"+ver] {
				seen[chk.name+"\x00"+ver] = true
				out = append(out, Component{
					Ecosystem:   "php",
					Name:        chk.name,
					Version:     ver,
					InstallPath: sanitizeField(full, 1024),
				})
			}
		}
	}
	return out
}

// ParsePythonPyprojectAndPoetryLock reads poetry.lock and pyproject.toml
// read-only to surface exact Python framework versions (Django, Flask, FastAPI, etc.).
func ParsePythonPyprojectAndPoetryLock(dir string) []Component {
	var out []Component
	seen := map[string]bool{}
	add := func(name, ver, path string) {
		name = strings.ToLower(sanitizeField(name, 256))
		ver = sanitizeField(ver, 128)
		if name == "" || ver == "" || name == "python" {
			return
		}
		k := name + "\x00" + ver + "\x00" + path
		if seen[k] || len(out) >= 5000 {
			return
		}
		seen[k] = true
		out = append(out, Component{
			Ecosystem:   "pypi",
			Name:        name,
			Version:     ver,
			InstallPath: sanitizeField(path, 1024),
		})
	}

	// 1. poetry.lock (exact locked versions)
	poetryLock := filepath.Join(dir, "poetry.lock")
	if data, err := readSmallRegularFile(poetryLock, 4<<20); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(data))
		inPkg := false
		var curName, curVer string
		flush := func() {
			if curName != "" && curVer != "" {
				add(curName, curVer, poetryLock)
			}
			curName, curVer = "", ""
		}
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "[[package]]" {
				flush()
				inPkg = true
				continue
			}
			if strings.HasPrefix(line, "[") {
				if inPkg {
					flush()
				}
				inPkg = false
				continue
			}
			if !inPkg {
				continue
			}
			if m := rePoetryKV.FindStringSubmatch(line); len(m) == 3 {
				if m[1] == "name" {
					curName = m[2]
				} else if m[1] == "version" {
					curVer = m[2]
				}
			}
		}
		flush()
	}

	// 2. pyproject.toml (pinned dependencies)
	pyproject := filepath.Join(dir, "pyproject.toml")
	if data, err := readSmallRegularFile(pyproject, 512<<10); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(data))
		inPoetryDeps := false
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if strings.HasPrefix(line, "[") {
				inPoetryDeps = strings.Contains(strings.ToLower(line), "tool.poetry.dependencies")
				continue
			}
			if m := rePyprojectInline.FindStringSubmatch(line); len(m) == 3 {
				add(m[1], m[2], pyproject)
				continue
			}
			if inPoetryDeps {
				if m := rePyprojectPoetry.FindStringSubmatch(line); len(m) == 3 {
					add(m[1], m[2], pyproject)
				}
			}
		}
	}
	return out
}

// ParseNodeLockAndModules parses pnpm-lock.yaml and yarn.lock read-only so
// Node.js apps that do not ship npm package-lock.json still report exact versions.
func ParseNodeLockAndModules(dir string) []Component {
	var out []Component
	seen := map[string]bool{}
	add := func(name, ver, path string) {
		name = sanitizeField(name, 256)
		ver = sanitizeField(ver, 128)
		if name == "" || ver == "" {
			return
		}
		k := name + "\x00" + ver + "\x00" + path
		if seen[k] || len(out) >= 5000 {
			return
		}
		seen[k] = true
		out = append(out, Component{
			Ecosystem:   "npm",
			Name:        name,
			Version:     ver,
			InstallPath: sanitizeField(path, 1024),
		})
	}

	// 1. pnpm-lock.yaml (v6 & v9 packages: section)
	pnpmLock := filepath.Join(dir, "pnpm-lock.yaml")
	if data, err := readSmallRegularFile(pnpmLock, 8<<20); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(data))
		inPackages := false
		for sc.Scan() {
			line := sc.Text()
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
				inPackages = strings.HasPrefix(trimmed, "packages:")
				continue
			}
			if !inPackages {
				continue
			}
			if m := rePnpmPkgKey.FindStringSubmatch(line); len(m) == 3 {
				add(m[1], m[2], pnpmLock)
			}
		}
	}

	// 2. yarn.lock (v1 & berry)
	yarnLock := filepath.Join(dir, "yarn.lock")
	if data, err := readSmallRegularFile(yarnLock, 8<<20); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(data))
		var curPkg string
		for sc.Scan() {
			line := sc.Text()
			if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
				curPkg = ""
				if strings.HasSuffix(strings.TrimSpace(line), ":") {
					if m := reYarnHeader.FindStringSubmatch(strings.TrimSpace(line)); len(m) == 2 {
						curPkg = m[1]
					}
				}
				continue
			}
			if curPkg != "" {
				if m := reYarnVersion.FindStringSubmatch(line); len(m) == 2 {
					add(curPkg, m[1], yarnLock)
					curPkg = ""
				}
			}
		}
	}

	return out
}

func discoverWebServerRoots() []string {
	var confCandidates []string
	if runtime.GOOS == "windows" {
		confCandidates = []string{
			`C:\nginx\conf\nginx.conf`,
			`C:\Apache24\conf\httpd.conf`,
		}
	} else {
		confCandidates = []string{
			"/etc/nginx/nginx.conf",
			"/usr/local/nginx/conf/nginx.conf",
			"/etc/httpd/conf/httpd.conf",
			"/etc/apache2/apache2.conf",
		}
		for _, pattern := range []string{
			"/etc/nginx/conf.d/*.conf",
			"/etc/nginx/sites-enabled/*",
			"/etc/apache2/sites-enabled/*.conf",
			"/etc/httpd/conf.d/*.conf",
		} {
			if matches, err := filepath.Glob(pattern); err == nil {
				confCandidates = append(confCandidates, matches...)
			}
		}
	}
	seen := map[string]bool{}
	var roots []string
	for i, conf := range confCandidates {
		if i >= 64 {
			break
		}
		data, err := readSmallRegularFile(conf, 256<<10)
		if err != nil {
			continue
		}
		for _, m := range reWebrootConf.FindAllSubmatch(data, 32) {
			if len(m) != 2 {
				continue
			}
			dir := strings.TrimSpace(string(m[1]))
			if dir == "" || strings.Contains(dir, "$") {
				continue
			}
			cleaned := filepath.Clean(dir)
			if seen[cleaned] {
				continue
			}
			if st, err := os.Stat(cleaned); err == nil && st.IsDir() {
				seen[cleaned] = true
				roots = append(roots, cleaned)
				// Also check parent directory (e.g., Laravel/ThinkPHP root is /var/www/app/public -> /var/www/app)
				parent := filepath.Dir(cleaned)
				if !seen[parent] && parent != "/" && parent != cleaned {
					if pst, pErr := os.Stat(parent); pErr == nil && pst.IsDir() {
						seen[parent] = true
						roots = append(roots, parent)
					}
				}
			}
		}
	}
	return roots
}

func pythonSiteDirsForProcess(p RunningProcess) []string {
	seen := map[string]bool{}
	var dirs []string
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		c := filepath.Clean(d)
		if seen[c] {
			return
		}
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			seen[c] = true
			dirs = append(dirs, c)
		}
	}
	addEnvRoot := func(root string) {
		if root == "" {
			return
		}
		add(filepath.Join(root, "Lib", "site-packages"))
		for _, pat := range []string{
			filepath.Join(root, "lib", "python*", "site-packages"),
			filepath.Join(root, "lib", "python*", "dist-packages"),
			filepath.Join(root, "lib64", "python*", "site-packages"),
		} {
			if matches, err := filepath.Glob(pat); err == nil {
				for _, m := range matches {
					add(m)
				}
			}
		}
	}
	if p.ExePath != "" {
		addEnvRoot(filepath.Dir(filepath.Dir(p.ExePath)))
	}
	for _, key := range []string{"VIRTUAL_ENV", "CONDA_PREFIX"} {
		if root := p.Env[key]; root != "" {
			addEnvRoot(root)
		}
	}
	if pyPath := p.Env["PYTHONPATH"]; pyPath != "" {
		for _, part := range filepath.SplitList(pyPath) {
			add(part)
		}
	}
	if runtime.GOOS != "windows" {
		// Debian / Ubuntu / KylinOS system dist-packages where apt-installed frameworks live
		for _, pat := range []string{
			"/usr/lib/python3/dist-packages",
			"/usr/local/lib/python3*/dist-packages",
			"/usr/lib/python3*/site-packages",
		} {
			if matches, err := filepath.Glob(pat); err == nil {
				for _, m := range matches {
					add(m)
				}
			}
		}
	}
	return dirs
}

// CollectLiveRunningFrameworks performs strictly read-only, zero-downtime
// process-to-artifact discovery (Java, Python, Node/Bun/Deno, PHP, .NET/IIS,
// Go, Ruby). It reports file metadata and PID provenance, not proof of the
// exact framework version loaded in process memory.
func CollectLiveRunningFrameworks(ctx context.Context, procs []RunningProcess) []LiveFrameworkMatch {
	return collectLiveRunningFrameworks(ctx, procs, processIdentityMatches)
}

func collectLiveRunningFrameworks(
	ctx context.Context, procs []RunningProcess, identityMatches func(RunningProcess) bool,
) []LiveFrameworkMatch {
	var out []LiveFrameworkMatch
	seen := map[string]bool{}
	var currentProcessKeys []string
	add := func(c Component, p RunningProcess, source string) {
		c.Name = sanitizeField(c.Name, 512)
		c.Version = sanitizeField(c.Version, 256)
		c.InstallPath = sanitizeField(c.InstallPath, 1024)
		if c.Name == "" || c.Version == "" {
			return
		}
		if c.Architecture == "" {
			c.Architecture = runtime.GOARCH
		}
		k := strconv.Itoa(p.PID) + "\x00" + c.Ecosystem + "\x00" + strings.ToLower(c.Name) + "\x00" + c.Version + "\x00" + c.InstallPath
		if seen[k] || len(out) >= 4000 {
			return
		}
		seen[k] = true
		currentProcessKeys = append(currentProcessKeys, k)
		out = append(out, LiveFrameworkMatch{
			Ecosystem:      c.Ecosystem,
			Name:           c.Name,
			Version:        c.Version,
			Architecture:   c.Architecture,
			InstallPath:    c.InstallPath,
			RuntimeStatus:  "running_artifact",
			PID:            p.PID,
			ProcessName:    sanitizeField(p.Name, 128),
			EvidenceSource: source,
		})
	}

	// Cache disk parsing, not PID attribution. A shared site-packages directory,
	// node_modules tree, PHP deployment, or .NET app may serve several live
	// workers; every PID must retain its own evidence row.
	type sourcedComponent struct {
		component Component
		source    string
	}
	siteCache := map[string][]Component{}
	nodeCache := map[string][]sourcedComponent{}
	phpCache := map[string][]Component{}
	dotnetCache := map[string][]Component{}
	goCache := map[string][]Component{}

	for _, p := range procs {
		if ctx.Err() != nil {
			break
		}
		if p.StartMarker != "" && !identityMatches(p) {
			continue
		}
		currentProcessKeys = currentProcessKeys[:0]
		startIndex := len(out)
		lower := strings.ToLower(p.Name)

		// 1. Live Java processes (mapped JARs from /proc/<pid>/maps + -jar/-cp/-Dcatalina.home)
		if strings.Contains(lower, "java") || strings.Contains(lower, "tomcat") ||
			strings.Contains(lower, "weblogic") || strings.Contains(lower, "tongweb") ||
			strings.Contains(lower, "nacos") || strings.Contains(lower, "jetty") {
			// A shared archive can serve multiple live processes. Keep one scan per
			// process so every PID retains its own provenance instead of silently
			// attributing the first process's result to all instances.
			seenJar := map[string]bool{}
			inspectJar := func(jarPath, source string) {
				cleaned := filepath.Clean(jarPath)
				if seenJar[cleaned] {
					return
				}
				seenJar[cleaned] = true
				if comps, err := ParseJARDeep(cleaned); err == nil {
					for _, c := range comps {
						add(c, p, source)
					}
				}
			}
			for _, mapped := range p.MappedFiles {
				lm := strings.ToLower(mapped)
				if strings.HasSuffix(lm, ".jar") || strings.HasSuffix(lm, ".war") || strings.HasSuffix(lm, ".ear") {
					inspectJar(mapped, "live_proc_maps_jar")
				}
			}
			for i := 0; i < len(p.Args); i++ {
				arg := p.Args[i]
				if arg == "-jar" && i+1 < len(p.Args) {
					jp := p.Args[i+1]
					if !filepath.IsAbs(jp) && p.WorkDir != "" {
						jp = filepath.Join(p.WorkDir, jp)
					}
					inspectJar(jp, "live_java_fatjar")
				}
				if (arg == "-cp" || arg == "-classpath") && i+1 < len(p.Args) {
					for _, entry := range filepath.SplitList(p.Args[i+1]) {
						entry = strings.TrimSuffix(entry, "*")
						le := strings.ToLower(entry)
						if strings.HasSuffix(le, ".jar") || strings.HasSuffix(le, ".war") || strings.HasSuffix(le, ".ear") {
							inspectJar(entry, "live_java_classpath")
						}
					}
				}
				for _, prop := range []string{"-Dcatalina.home=", "-Dcatalina.base=", "-Dnacos.home=", "-Djetty.home=", "-Dweblogic.home=", "-Dtongweb.home="} {
					if strings.HasPrefix(arg, prop) {
						home := strings.TrimPrefix(arg, prop)
						if jars, err := filepath.Glob(filepath.Join(home, "lib", "*.jar")); err == nil {
							for idx, jp := range jars {
								if idx >= 120 {
									break
								}
								inspectJar(jp, "live_java_home_lib")
							}
						}
					}
				}
			}
			for _, envKey := range []string{"CATALINA_HOME", "CATALINA_BASE", "NACOS_HOME", "JETTY_HOME", "TONGWEB_HOME", "WL_HOME"} {
				if home := p.Env[envKey]; home != "" {
					if jars, err := filepath.Glob(filepath.Join(home, "lib", "*.jar")); err == nil {
						for idx, jp := range jars {
							if idx >= 120 {
								break
							}
							inspectJar(jp, "live_java_env_lib")
						}
					}
				}
			}
		}

		// 2. Live Python processes (virtualenv / conda / PYTHONPATH / dist-packages / pyproject / poetry.lock)
		if strings.Contains(lower, "python") || strings.Contains(lower, "uvicorn") ||
			strings.Contains(lower, "gunicorn") || strings.Contains(lower, "celery") {
			for _, sp := range pythonSiteDirsForProcess(p) {
				comps, cached := siteCache[sp]
				if !cached {
					comps = scanSitePackages(sp, 2000)
					siteCache[sp] = comps
				}
				for _, c := range comps {
					add(c, p, "live_python_site_packages")
				}
			}
			candDirs := InferAppWorkDirs(p.Name, p.Args)
			if p.WorkDir != "" {
				candDirs = append([]string{p.WorkDir}, candDirs...)
			}
			for _, dir := range candDirs {
				if data, err := readSmallRegularFile(filepath.Join(dir, "requirements.txt"), 256<<10); err == nil {
					for _, c := range ParseRequirementsTxt(bytes.NewReader(data), filepath.Join(dir, "requirements.txt")) {
						add(c, p, "live_python_requirements")
					}
				}
				for _, c := range ParsePythonPyprojectAndPoetryLock(dir) {
					add(c, p, "live_python_pyproject")
				}
			}
		}

		// 3. Live Node.js / PM2 / Bun / Deno processes (walk up from entrypoint to node_modules + lockfiles)
		if lower == "node" || lower == "node.exe" || strings.Contains(lower, "pm2") ||
			lower == "bun" || lower == "bun.exe" || lower == "deno" || lower == "deno.exe" {
			candDirs := InferAppWorkDirs(p.Name, p.Args)
			if p.WorkDir != "" {
				candDirs = append([]string{p.WorkDir}, candDirs...)
			}
			for _, startDir := range candDirs {
				cur := filepath.Clean(startDir)
				for depth := 0; depth < 4 && cur != "" && cur != "/" && cur != "."; depth++ {
					comps, cached := nodeCache[cur]
					if !cached {
						comps = nil
						lockPath := filepath.Join(cur, "package-lock.json")
						if data, err := readSmallRegularFile(lockPath, 8<<20); err == nil {
							if parsed, pErr := ParsePackageLockJSON(bytes.NewReader(data), lockPath); pErr == nil {
								for _, c := range parsed {
									comps = append(comps, sourcedComponent{component: c, source: "live_node_package_lock"})
								}
							}
						}
						for _, c := range ParseNodeLockAndModules(cur) {
							comps = append(comps, sourcedComponent{component: c, source: "live_node_lockfile"})
						}
						for _, c := range scanNodeModulesDir(filepath.Join(cur, "node_modules")) {
							comps = append(comps, sourcedComponent{component: c, source: "live_node_modules"})
						}
						nodeCache[cur] = comps
					}
					for _, entry := range comps {
						add(entry.component, p, entry.source)
					}
					parent := filepath.Dir(cur)
					if parent == cur {
						break
					}
					cur = parent
				}
			}
		}

		// 4. Live PHP / Nginx / Apache processes (composer.lock + installed.json + source version constants + WordPress)
		if strings.Contains(lower, "php") || strings.Contains(lower, "nginx") ||
			strings.Contains(lower, "httpd") || strings.Contains(lower, "apache") {
			candDirs := InferAppWorkDirs(p.Name, p.Args)
			if p.WorkDir != "" {
				candDirs = append(candDirs, p.WorkDir)
			}
			if wr := p.Env["WEBROOT"]; wr != "" {
				candDirs = append(candDirs, wr)
			}
			candDirs = append(candDirs, discoverWebServerRoots()...)
			for _, dir := range candDirs {
				cleaned := filepath.Clean(dir)
				comps, cached := phpCache[cleaned]
				if !cached {
					comps = inspectPHPDir(cleaned)
					phpCache[cleaned] = comps
				}
				for _, c := range comps {
					add(c, p, "live_php_runtime")
				}
			}
		}

		// 5. Live .NET / IIS (w3wp.exe) processes (*.deps.json from AppPool physicalPath or dotnet argv)
		if strings.Contains(lower, "dotnet") || strings.Contains(lower, "w3wp") ||
			strings.Contains(lower, "iisexpress") || strings.Contains(lower, "kestrel") {
			candDirs := InferAppWorkDirs(p.Name, p.Args)
			if p.WorkDir != "" {
				candDirs = append(candDirs, p.WorkDir)
			}
			for _, dir := range candDirs {
				cleaned := filepath.Clean(dir)
				comps, cached := dotnetCache[cleaned]
				if !cached {
					comps = nil
					if entries, err := os.ReadDir(cleaned); err == nil {
						for i, ent := range entries {
							if i >= 200 || ent.IsDir() || !strings.HasSuffix(strings.ToLower(ent.Name()), ".deps.json") {
								continue
							}
							depsPath := filepath.Join(cleaned, ent.Name())
							if data, rErr := readSmallRegularFile(depsPath, 8<<20); rErr == nil {
								if parsed, pErr := ParseDotnetDepsJSON(bytes.NewReader(data), depsPath); pErr == nil {
									comps = append(comps, parsed...)
								}
							}
						}
					}
					dotnetCache[cleaned] = comps
				}
				for _, c := range comps {
					add(c, p, "live_dotnet_deps_json")
				}
			}
		}

		// 6. Live Go binaries (embedded debug/buildinfo, zero exec)
		if p.ExePath != "" {
			comps, cached := goCache[p.ExePath]
			if !cached {
				if bi, err := buildinfo.ReadFile(p.ExePath); err == nil && bi != nil {
					if goVer := strings.TrimPrefix(strings.TrimSpace(bi.GoVersion), "go"); goVer != "" {
						comps = append(comps, Component{Ecosystem: "runtime", Name: "go", Version: goVer, InstallPath: p.ExePath})
					}
					for i, dep := range bi.Deps {
						if i >= 300 || dep == nil {
							break
						}
						mod := dep
						if dep.Replace != nil {
							mod = dep.Replace
						}
						if mod.Path == "" || mod.Version == "" || mod.Version == "(devel)" {
							continue
						}
						comps = append(comps, Component{Ecosystem: "golang", Name: mod.Path, Version: strings.TrimPrefix(mod.Version, "v"), InstallPath: p.ExePath})
					}
				}
				goCache[p.ExePath] = comps
			}
			for _, c := range comps {
				add(c, p, "live_go_buildinfo")
			}
		}

		// 7. Live Ruby processes
		if (strings.Contains(lower, "ruby") || strings.Contains(lower, "puma") || strings.Contains(lower, "unicorn")) && p.WorkDir != "" {
			gemPath := filepath.Join(p.WorkDir, "Gemfile.lock")
			if data, err := readSmallRegularFile(gemPath, 2<<20); err == nil {
				for _, c := range ParseGemfileLock(bytes.NewReader(data), gemPath) {
					add(c, p, "live_ruby_gemfile")
				}
			}
		}
		if p.StartMarker != "" {
			if !identityMatches(p) {
				// A PID may have exited or been reused while archive metadata was
				// read; never attribute those versions to the new process.
				for _, key := range currentProcessKeys {
					delete(seen, key)
				}
				out = out[:startIndex]
				continue
			}
			for i := startIndex; i < len(out); i++ {
				out[i].ProcessIdentityVerified = true
			}
		}
	}
	return out
}

func inspectPHPDir(dir string) []Component {
	var out []Component
	composerPath := filepath.Join(dir, "composer.lock")
	if data, err := readSmallRegularFile(composerPath, 8<<20); err == nil {
		if comps, pErr := ParseComposerLock(bytes.NewReader(data), composerPath); pErr == nil {
			out = append(out, comps...)
		}
	}
	installedPath := filepath.Join(dir, "vendor", "composer", "installed.json")
	if data, err := readSmallRegularFile(installedPath, 8<<20); err == nil {
		if comps, pErr := ParseComposerInstalledJSON(bytes.NewReader(data), installedPath); pErr == nil {
			out = append(out, comps...)
		}
	}
	wpPath := filepath.Join(dir, "wp-includes", "version.php")
	if data, err := readSmallRegularFile(wpPath, 64<<10); err == nil {
		if comp, ok := ParseWordPressVersion(bytes.NewReader(data), wpPath); ok {
			out = append(out, comp)
		}
	}
	out = append(out, ParsePHPFrameworkSourceVersion(dir)...)
	return out
}
