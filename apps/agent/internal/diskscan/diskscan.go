// Package diskscan provides an EDR-grade, silent, cross-platform full-disk and
// full-path scanner for Windows, Linux, and KylinOS. It enumerates every local
// fixed drive / mounted physical filesystem without relying on hardcoded folder
// whitelists, while enforcing strict secret-file exclusion, symlink/reparse loop
// immunity, pseudo/network mount exclusion, and gentle CPU/memory budgets.
package diskscan

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// deniedSecretRe hard-blocks credentials, private keys, shadow files, keystores,
// and OS secret hives across every scan scope and probe.
var deniedSecretRe = regexp.MustCompile(`(?i)(^|[\\/._-])(shadow|gshadow|id_rsa|id_ed25519|id_ecdsa|id_dsa|htpasswd|netrc|pgpass|credentials?|secrets?|master\.key|private|ntds\.dit|sam|security|truststore|keytab|wallet)([\\/._-]|$)|\.(key|pem|pfx|p12|p8|ppk|jks|keystore|kdbx|kdb|keytab|env)$`)

// IsDeniedSecretPath reports whether path targets sensitive credential material
// that the read-only agent must never read, index, or expose.
func IsDeniedSecretPath(path string) bool {
	cleaned := filepath.ToSlash(filepath.Clean(path))
	lower := strings.ToLower(cleaned)
	if strings.HasPrefix(lower, "/proc/") && (strings.HasSuffix(lower, "/environ") || strings.Contains(lower, "/fd/")) {
		return true
	}
	if strings.Contains(lower, "/.ssh/") || strings.Contains(lower, "/.aws/") || strings.Contains(lower, "/.kube/") {
		return true
	}
	return deniedSecretRe.MatchString(cleaned)
}

var (
	rootsOverrideMu sync.RWMutex
	rootsOverride   []string
)

// SetRootsOverrideForTest restricts full-disk scans to explicit temp directories
// during automated unit tests. Passing nil restores real OS disk enumeration.
func SetRootsOverrideForTest(roots []string) {
	rootsOverrideMu.Lock()
	if roots == nil {
		rootsOverride = nil
	} else {
		rootsOverride = append([]string(nil), roots...)
	}
	rootsOverrideMu.Unlock()
	InvalidateHostIndexCache()
}

// LocalDiskRoots returns all local fixed volumes on Windows (A:\..Z:\) or all
// local mounted physical filesystem roots on Linux / KylinOS.
func LocalDiskRoots() ([]string, map[string]bool) {
	rootsOverrideMu.RLock()
	if len(rootsOverride) > 0 {
		out := append([]string(nil), rootsOverride...)
		rootsOverrideMu.RUnlock()
		return out, nil
	}
	rootsOverrideMu.RUnlock()
	return osLocalDiskRoots()
}

// WalkOptions controls an EDR full-disk or targeted directory traversal.
type WalkOptions struct {
	// PriorityRoots are scanned BEFORE the full-disk sweep (e.g. running process
	// directories) so active business systems are found within milliseconds.
	PriorityRoots []string
	// ExplicitRoots overrides full-disk enumeration when set (used for targeted
	// root aliases such as webroot / running_apps). When empty, LocalDiskRoots()
	// is scanned completely.
	ExplicitRoots []string
	// MaxDepth bounds directory recursion depth relative to each scan root.
	// Defaults to 16 for full-disk scans.
	MaxDepth int
	// MaxEntries bounds total visited filesystem entries (default 400,000).
	MaxEntries int
	// Budget caps wall-clock scan duration so production servers are never starved.
	Budget time.Duration
	// SkipNodeModules skips descending into node_modules directories.
	SkipNodeModules bool
	// SkipHiddenDirs skips dot-prefixed directories (e.g. .git, .cache).
	SkipHiddenDirs bool
	// Workers sets bounded concurrency for full-disk traversal (default 2..4).
	Workers int
	// OnDir is called for each non-skipped directory; returning false skips its subtree.
	OnDir func(path string, name string, depth int) bool
	// OnFile is called for each non-secret regular file; returning false stops the scan.
	OnFile func(path string, d os.DirEntry) bool
}

// WalkStats reports execution telemetry from WalkFullDisk.
type WalkStats struct {
	RootsScanned   []string `json:"rootsScanned"`
	EntriesVisited int      `json:"entriesVisited"`
	DirsVisited    int      `json:"dirsVisited"`
	Truncated      bool     `json:"truncated"`
	ElapsedMs      int64    `json:"elapsedMs"`
}

// ShouldSkipSystemDir skips strictly OS-kernel pseudo-filesystems, trash/recycle
// bins, package caches, VCS trees, and OS driver/font noise — NEVER skipping any
// arbitrary user/business deployment directory on any drive or mountpoint.
func ShouldSkipSystemDir(path string, name string, excludedMounts map[string]bool) bool {
	if excludedMounts != nil && excludedMounts[filepath.Clean(path)] {
		return true
	}
	lowerName := strings.ToLower(name)
	switch lowerName {
	case ".git", ".svn", ".hg", "__pycache__", ".pytest_cache", ".mypy_cache",
		".cache", ".npm", ".yarn", ".pnpm-store", ".cargo", ".rustup",
		".trash", ".snapshots", "lost+found", "$recycle.bin",
		"system volume information", "msocache", "config.msi", "perflogs",
		"recovery", "windows.old", "$windows.~bt", "$windows.~ws",
		".ssh", ".aws", ".kube", ".gnupg", ".azure", ".gcloud":
		return true
	}

	slash := strings.ToLower(filepath.ToSlash(filepath.Clean(path)))
	if runtime.GOOS == "windows" {
		// Strip drive prefix (e.g., "c:/windows/winsxs" -> "/windows/winsxs")
		rel := slash
		if len(rel) >= 2 && rel[1] == ':' {
			rel = rel[2:]
		}
		for _, prefix := range []string{
			"/windows/winsxs",
			"/windows/installer",
			"/windows/softwaredistribution",
			"/windows/assembly",
			"/windows/servicing",
			"/windows/fonts",
			"/windows/globalization",
			"/windows/ime",
			"/windows/speech",
			"/windows/temp",
			"/windows/logs",
			"/windows/system32/driverstore",
			"/windows/system32/catroot",
			"/windows/system32/catroot2",
			"/windows/syswow64",
			"/programdata/microsoft/windows defender",
			"/programdata/package cache",
		} {
			if rel == prefix {
				return true
			}
		}
		for _, suffix := range []string{
			"/appdata/local/temp",
			"/appdata/local/microsoft/windows",
			"/appdata/local/packages",
			"/appdata/local/crashdumps",
			"/appdata/local/google/chrome/user data",
			"/appdata/local/microsoft/edge/user data",
		} {
			if strings.HasSuffix(rel, suffix) {
				return true
			}
		}
		return false
	}

	// Linux & KylinOS exact pseudo/virtual/OS-noise directories (matching exact dir skips the entire subtree
	// during root "/" traversal while never blocking explicit test roots placed under /tmp).
	for _, prefix := range []string{
		"/proc", "/sys", "/dev", "/run", "/tmp",
		"/var/run", "/var/lock", "/var/tmp", "/var/cache", "/var/log", "/var/spool",
		"/var/lib/docker/overlay2", "/var/lib/docker/containers",
		"/var/lib/containerd/io.containerd.snapshotter",
		"/var/lib/kubelet/pods",
		"/snap", "/cdrom", "/media",
		"/usr/share/doc", "/usr/share/man", "/usr/share/locale",
		"/usr/share/icons", "/usr/share/fonts", "/usr/share/info",
		"/usr/share/zoneinfo", "/usr/share/i18n", "/usr/include",
		"/lib/modules", "/usr/lib/modules", "/boot",
	} {
		if slash == prefix {
			return true
		}
	}
	if strings.HasPrefix(slash, "/usr/src/linux-headers") {
		return true
	}
	return false
}

// isUnderSkippedSystemRoot filters auto-discovered PriorityRoots (e.g., /proc, /run/*,
// /var/spool/*, or excluded virtual/network mounts) before Phase 1 enters them.
func isUnderSkippedSystemRoot(cleaned string, excludedMounts map[string]bool) bool {
	if ShouldSkipSystemDir(cleaned, filepath.Base(cleaned), excludedMounts) {
		return true
	}
	slash := strings.ToLower(filepath.ToSlash(cleaned))
	for mp := range excludedMounts {
		mpSlash := strings.ToLower(filepath.ToSlash(filepath.Clean(mp)))
		if mpSlash != "/" && mpSlash != "" && (slash == mpSlash || strings.HasPrefix(slash, mpSlash+"/")) {
			return true
		}
	}
	if runtime.GOOS != "windows" {
		for _, prefix := range []string{
			"/proc", "/sys", "/dev", "/run", "/var/run", "/var/lock",
			"/var/cache", "/var/log", "/var/spool",
			"/var/lib/docker/overlay2", "/var/lib/docker/containers",
			"/var/lib/containerd/io.containerd.snapshotter",
			"/var/lib/kubelet/pods",
		} {
			if slash == prefix || strings.HasPrefix(slash, prefix+"/") {
				return true
			}
		}
	}
	return false
}

// subtreeScanPriority orders Phase-2 full-disk top-level subtrees so arbitrary
// business/data directories and non-system drives are ALWAYS scanned BEFORE bulky
// OS system trees (/usr, /var, /lib, C:\Windows, C:\Users).
func subtreeScanPriority(dir string) int {
	slash := strings.ToLower(filepath.ToSlash(filepath.Clean(dir)))
	if runtime.GOOS == "windows" {
		sysDrive := strings.ToLower(strings.TrimRight(os.Getenv("SystemDrive"), `\/`))
		if sysDrive == "" {
			sysDrive = "c:"
		}
		if len(slash) >= 2 && slash[1] == ':' && slash[:2] != sysDrive {
			return 0 // Non-system data drives (D:\, E:\, G:\, ...) always first
		}
		rel := slash
		if len(rel) >= 2 && rel[1] == ':' {
			rel = rel[2:]
		}
		switch rel {
		case "/windows":
			return 3
		case "/users":
			return 2
		default:
			return 1 // Business roots & Program Files / ProgramData on SystemDrive
		}
	}
	switch slash {
	case "/usr", "/lib", "/lib64", "/bin", "/sbin":
		return 3
	case "/var":
		return 2
	default:
		return 0 // Arbitrary enterprise paths (/u01, /biz_gw, /app, /data, /opt, /srv, /etc, /home, /mnt, ...)
	}
}

// WalkFullDisk traverses PriorityRoots followed by either ExplicitRoots or EVERY
// local disk/filesystem on Windows, Linux, and KylinOS silently in the background.
func WalkFullDisk(ctx context.Context, opts WalkOptions) WalkStats {
	start := time.Now()
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = 24
	}
	maxEntries := opts.MaxEntries
	if maxEntries <= 0 {
		maxEntries = 2500000
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU() / 2
		if workers < 2 {
			workers = 2
		}
		if workers > 4 {
			workers = 4
		}
	}

	walkCtx := ctx
	var cancel context.CancelFunc
	if opts.Budget > 0 {
		walkCtx, cancel = context.WithTimeout(ctx, opts.Budget)
		defer cancel()
	}

	var roots []string
	var excludedMounts map[string]bool
	usingTestOverride := false
	if len(opts.ExplicitRoots) > 0 {
		roots = opts.ExplicitRoots
	} else {
		rootsOverrideMu.RLock()
		usingTestOverride = len(rootsOverride) > 0
		rootsOverrideMu.RUnlock()
		roots, excludedMounts = LocalDiskRoots()
	}

	var (
		visitedMu      sync.Mutex
		visitedDirs    = make(map[string]bool, 4096)
		entriesVisited atomic.Int64
		dirsVisited    atomic.Int64
		stopped        atomic.Bool
		truncated      atomic.Bool
	)

	markDirVisited := func(path string, d os.DirEntry) bool {
		key := dirIdentity(path, d)
		visitedMu.Lock()
		if visitedDirs[key] {
			visitedMu.Unlock()
			return false
		}
		visitedDirs[key] = true
		visitedMu.Unlock()
		return true
	}

	var walkDir func(dir string, depth int)
	walkDir = func(dir string, depth int) {
		if stopped.Load() || walkCtx.Err() != nil {
			if walkCtx.Err() != nil {
				truncated.Store(true)
			}
			return
		}
		if depth > maxDepth {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		dirsVisited.Add(1)

		for _, d := range entries {
			if stopped.Load() {
				return
			}
			cur := entriesVisited.Add(1)
			if cur&255 == 0 {
				if walkCtx.Err() != nil {
					truncated.Store(true)
					return
				}
			}
			if cur&511 == 0 {
				// Gentle EDR CPU yielding so production services stay unaffected.
				runtime.Gosched()
			}
			if int(cur) > maxEntries {
				truncated.Store(true)
				stopped.Store(true)
				return
			}

			name := d.Name()
			fullPath := filepath.Join(dir, name)
			if isSymlinkOrReparse(fullPath, d) {
				continue
			}

			if d.IsDir() {
				if opts.SkipHiddenDirs && strings.HasPrefix(name, ".") {
					continue
				}
				if opts.SkipNodeModules && strings.EqualFold(name, "node_modules") {
					continue
				}
				if ShouldSkipSystemDir(fullPath, name, excludedMounts) {
					continue
				}
				if !markDirVisited(fullPath, d) {
					continue
				}
				if opts.OnDir != nil && !opts.OnDir(fullPath, name, depth+1) {
					continue
				}
				walkDir(fullPath, depth+1)
				continue
			}

			if IsDeniedSecretPath(fullPath) {
				continue
			}
			if opts.OnFile != nil && !opts.OnFile(fullPath, d) {
				stopped.Store(true)
				return
			}
		}
	}

	// Phase 1: Scan PriorityRoots first (running apps / active services) sequentially for instant hot hits.
	scannedRoots := make([]string, 0, len(opts.PriorityRoots)+len(roots))
	priorityRoots := opts.PriorityRoots
	if usingTestOverride {
		priorityRoots = nil
	}
	for _, pr := range priorityRoots {
		if stopped.Load() || walkCtx.Err() != nil {
			break
		}
		cleaned := filepath.Clean(strings.TrimSpace(pr))
		if cleaned == "" || IsDeniedSecretPath(cleaned) || isUnderSkippedSystemRoot(cleaned, excludedMounts) {
			continue
		}
		st, err := os.Stat(cleaned)
		if err != nil || !st.IsDir() {
			continue
		}
		if !markDirVisited(cleaned, nil) {
			continue
		}
		scannedRoots = append(scannedRoots, cleaned)
		if opts.OnDir == nil || opts.OnDir(cleaned, filepath.Base(cleaned), 0) {
			walkDir(cleaned, 0)
		}
	}

	// Phase 2: Full-disk / ExplicitRoots traversal with bounded parallel workers across top-level subtrees.
	type workItem struct {
		dir   string
		depth int
	}
	jobs := make([]workItem, 0, 64)
	for _, r := range roots {
		if stopped.Load() || walkCtx.Err() != nil {
			break
		}
		cleaned := filepath.Clean(strings.TrimSpace(r))
		if cleaned == "" {
			continue
		}
		st, err := os.Stat(cleaned)
		if err != nil || !st.IsDir() {
			continue
		}
		scannedRoots = append(scannedRoots, cleaned)
		// Read top-level entries of each drive / root mount to fan out across workers cleanly.
		topEntries, err := os.ReadDir(cleaned)
		if err != nil {
			continue
		}
		dirsVisited.Add(1)
		for _, d := range topEntries {
			if stopped.Load() || walkCtx.Err() != nil {
				break
			}
			cur := entriesVisited.Add(1)
			if int(cur) > maxEntries {
				truncated.Store(true)
				stopped.Store(true)
				break
			}
			name := d.Name()
			fullPath := filepath.Join(cleaned, name)
			if isSymlinkOrReparse(fullPath, d) {
				continue
			}
			if d.IsDir() {
				if opts.SkipHiddenDirs && strings.HasPrefix(name, ".") {
					continue
				}
				if opts.SkipNodeModules && strings.EqualFold(name, "node_modules") {
					continue
				}
				if ShouldSkipSystemDir(fullPath, name, excludedMounts) {
					continue
				}
				if !markDirVisited(fullPath, d) {
					continue
				}
				if opts.OnDir != nil && !opts.OnDir(fullPath, name, 1) {
					continue
				}
				jobs = append(jobs, workItem{dir: fullPath, depth: 1})
				continue
			}
			if IsDeniedSecretPath(fullPath) {
				continue
			}
			if opts.OnFile != nil && !opts.OnFile(fullPath, d) {
				stopped.Store(true)
				break
			}
		}
	}

	if len(jobs) > 0 && !stopped.Load() && walkCtx.Err() == nil {
		// Prioritize arbitrary business/data subtrees BEFORE bulky OS trees (/usr, /var, C:\Windows, C:\Users)
		// so enterprise applications in custom paths are always discovered immediately.
		sort.SliceStable(jobs, func(i, j int) bool {
			return subtreeScanPriority(jobs[i].dir) < subtreeScanPriority(jobs[j].dir)
		})
		nWorkers := workers
		if len(jobs) < nWorkers {
			nWorkers = len(jobs)
		}
		ch := make(chan workItem, len(jobs))
		for _, j := range jobs {
			ch <- j
		}
		close(ch)
		var wg sync.WaitGroup
		wg.Add(nWorkers)
		for i := 0; i < nWorkers; i++ {
			go func() {
				defer wg.Done()
				for item := range ch {
					if stopped.Load() || walkCtx.Err() != nil {
						return
					}
					walkDir(item.dir, item.depth)
				}
			}()
		}
		wg.Wait()
	}

	return WalkStats{
		RootsScanned:   scannedRoots,
		EntriesVisited: int(entriesVisited.Load()),
		DirsVisited:    int(dirsVisited.Load()),
		Truncated:      truncated.Load() || walkCtx.Err() != nil,
		ElapsedMs:      time.Since(start).Milliseconds(),
	}
}

// HostIndex holds all software, middleware, framework, and config artifacts
// discovered across a single silent full-disk pass.
type HostIndex struct {
	BuiltAt               time.Time
	Stats                 WalkStats
	JarArchives           []string
	MiddlewareBinaries    []string
	JavaMiddlewareHomes   []string
	SitePackagesDirs      []string
	RequirementsFiles     []string
	PackageLockFiles      []string
	NodeModulesDirs       []string
	ComposerLockFiles     []string
	WordPressVersionFiles []string
	DotnetDepsFiles       []string
	GemfileLockFiles      []string
	ConfigFilesByBase     map[string][]string
}

var indexedMiddlewareBins = map[string]bool{
	"nginx": true, "openresty": true, "httpd": true, "apache2": true,
	"haproxy": true, "caddy": true, "traefik": true, "envoy": true,
	"redis-server": true, "memcached": true, "mysqld": true, "mariadbd": true,
	"postgres": true, "mongod": true, "clickhouse-server": true,
	"etcd": true, "minio": true, "consul": true, "prometheus": true,
	"grafana-server": true, "grafana": true, "dockerd": true, "docker": true,
	"containerd": true, "kubelet": true, "sshd": true, "openssl": true,
	"java": true, "python3": true, "python": true, "node": true,
	"php": true, "php-fpm": true, "ruby": true, "go": true,
	"dotnet": true, "git": true, "curl": true, "sudo": true,
}

var indexedConfigNames = map[string]bool{
	"nginx.conf": true, "httpd.conf": true, "apache2.conf": true,
	"redis.conf": true, "redis.windows.conf": true,
	"my.cnf": true, "my.ini": true, "mysqld.cnf": true,
	"postgresql.conf": true, "server.xml": true, "web.xml": true,
	"application.yml": true, "application.yaml": true, "application.properties": true,
	"application-prod.yml": true, "application-prod.yaml": true, "application-prod.properties": true,
	"bootstrap.yml": true, "bootstrap.yaml": true, "bootstrap.properties": true,
	"daemon.json": true, "sshd_config": true, "sysctl.conf": true,
	"tongweb.xml": true, "applicationhost.config": true,
}

var (
	hostIndexMu    sync.Mutex
	cachedHostIdx  *HostIndex
	hostIndexTTL   = 60 * time.Second
)

// InvalidateHostIndexCache clears the cached single-pass full-disk host index.
func InvalidateHostIndexCache() {
	hostIndexMu.Lock()
	cachedHostIdx = nil
	hostIndexMu.Unlock()
}

// BuildHostIndex performs ONE silent, EDR-grade full-disk pass across all local
// drives/mounts (cached for 60s so multi-scope SBOM + probes never rescan disk).
func BuildHostIndex(ctx context.Context, priorityRoots []string, budget time.Duration) *HostIndex {
	hostIndexMu.Lock()
	if cachedHostIdx != nil && time.Since(cachedHostIdx.BuiltAt) < hostIndexTTL {
		idx := cachedHostIdx
		hostIndexMu.Unlock()
		return idx
	}
	hostIndexMu.Unlock()

	if budget <= 0 {
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			budget = rem * 2 / 3
			if budget < 5*time.Second {
				budget = rem
			}
			if budget > 90*time.Second {
				budget = 90 * time.Second
			}
		} else {
			budget = 45 * time.Second
		}
	}

	idx := &HostIndex{
		BuiltAt:           time.Now(),
		ConfigFilesByBase: make(map[string][]string, 32),
	}
	var mu sync.Mutex
	seenHomes := make(map[string]bool, 32)
	addHome := func(h string) {
		c := filepath.Clean(h)
		if !seenHomes[c] && len(idx.JavaMiddlewareHomes) < 1024 {
			seenHomes[c] = true
			idx.JavaMiddlewareHomes = append(idx.JavaMiddlewareHomes, c)
		}
	}

	stats := WalkFullDisk(ctx, WalkOptions{
		PriorityRoots:   priorityRoots,
		MaxDepth:        24,
		MaxEntries:      2500000,
		Budget:          budget,
		SkipHiddenDirs:  false, // ShouldSkipSystemDir skips .git/.cache/.ssh while preserving .m2/.venv/.local
		SkipNodeModules: false, // Capture top-level node_modules, then prune recursion inside OnDir
		OnDir: func(path string, name string, _ int) bool {
			lower := strings.ToLower(name)
			if lower == "node_modules" {
				mu.Lock()
				if len(idx.NodeModulesDirs) < 1024 {
					idx.NodeModulesDirs = append(idx.NodeModulesDirs, path)
				}
				mu.Unlock()
				return false // Do not recurse into hundreds of thousands of nested node_modules files!
			}
			if lower == "site-packages" || lower == "dist-packages" {
				mu.Lock()
				if len(idx.SitePackagesDirs) < 1024 {
					idx.SitePackagesDirs = append(idx.SitePackagesDirs, path)
				}
				mu.Unlock()
				return false // scanSitePackages reads *.dist-info directly without full recursion
			}
			if strings.Contains(lower, "tomcat") || strings.Contains(lower, "weblogic") ||
				strings.Contains(lower, "tongweb") || strings.Contains(lower, "nacos") ||
				strings.Contains(lower, "elasticsearch") || strings.Contains(lower, "kafka") ||
				strings.Contains(lower, "zookeeper") || strings.Contains(lower, "activemq") ||
				strings.Contains(lower, "rocketmq") || strings.Contains(lower, "wildfly") ||
				strings.Contains(lower, "jboss") || strings.Contains(lower, "jetty") {
				mu.Lock()
				addHome(path)
				mu.Unlock()
			}
			return true
		},
		OnFile: func(path string, d os.DirEntry) bool {
			name := d.Name()
			lower := strings.ToLower(name)
			ext := filepath.Ext(lower)

			// 1. Java archives (.jar/.war/.ear) & Java middleware home markers
			if ext == ".jar" || ext == ".war" || ext == ".ear" {
				mu.Lock()
				if len(idx.JarArchives) < 16000 {
					idx.JarArchives = append(idx.JarArchives, path)
				}
				if lower == "catalina.jar" {
					addHome(filepath.Dir(filepath.Dir(path)))
				} else if strings.HasPrefix(lower, "nacos-server-") ||
					strings.HasPrefix(lower, "elasticsearch-") ||
					strings.HasPrefix(lower, "kafka_") ||
					strings.HasPrefix(lower, "zookeeper-") ||
					strings.HasPrefix(lower, "activemq-broker-") ||
					strings.HasPrefix(lower, "rocketmq-broker-") ||
					strings.HasPrefix(lower, "jetty-server-") ||
					strings.HasPrefix(lower, "wildfly-server-") {
					addHome(filepath.Dir(filepath.Dir(path)))
				}
				mu.Unlock()
				return true
			}

			// 2. Framework lockfiles & descriptors
			switch lower {
			case "requirements.txt":
				mu.Lock()
				if len(idx.RequirementsFiles) < 1024 {
					idx.RequirementsFiles = append(idx.RequirementsFiles, path)
				}
				mu.Unlock()
			case "package-lock.json":
				mu.Lock()
				if len(idx.PackageLockFiles) < 1024 {
					idx.PackageLockFiles = append(idx.PackageLockFiles, path)
				}
				mu.Unlock()
			case "composer.lock":
				mu.Lock()
				if len(idx.ComposerLockFiles) < 1024 {
					idx.ComposerLockFiles = append(idx.ComposerLockFiles, path)
				}
				mu.Unlock()
			case "gemfile.lock":
				mu.Lock()
				if len(idx.GemfileLockFiles) < 1024 {
					idx.GemfileLockFiles = append(idx.GemfileLockFiles, path)
				}
				mu.Unlock()
			case "version.php":
				if strings.EqualFold(filepath.Base(filepath.Dir(path)), "wp-includes") {
					mu.Lock()
					if len(idx.WordPressVersionFiles) < 512 {
						idx.WordPressVersionFiles = append(idx.WordPressVersionFiles, path)
					}
					mu.Unlock()
				}
			case "registry.xml":
				mu.Lock()
				addHome(filepath.Dir(path))
				mu.Unlock()
			case "tongweb.xml":
				mu.Lock()
				addHome(filepath.Dir(filepath.Dir(path)))
				mu.Unlock()
			}
			if strings.HasSuffix(lower, ".deps.json") {
				mu.Lock()
				if len(idx.DotnetDepsFiles) < 1024 {
					idx.DotnetDepsFiles = append(idx.DotnetDepsFiles, path)
				}
				mu.Unlock()
			}

			// 3. Config files anywhere on disk
			if indexedConfigNames[lower] {
				mu.Lock()
				list := idx.ConfigFilesByBase[lower]
				if len(list) < 256 {
					idx.ConfigFilesByBase[lower] = append(list, path)
				}
				mu.Unlock()
			}

			// 4. Allowlisted middleware / runtime binaries anywhere on disk
			baseNoExt := strings.TrimSuffix(lower, ".exe")
			if indexedMiddlewareBins[baseNoExt] {
				// On Windows require .exe; on Unix require executable bit or regular file check later
				if runtime.GOOS == "windows" {
					if ext == ".exe" {
						mu.Lock()
						if len(idx.MiddlewareBinaries) < 1024 {
							idx.MiddlewareBinaries = append(idx.MiddlewareBinaries, path)
						}
						mu.Unlock()
					}
				} else if ext == "" {
					if info, err := d.Info(); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0111 != 0 {
						mu.Lock()
						if len(idx.MiddlewareBinaries) < 1024 {
							idx.MiddlewareBinaries = append(idx.MiddlewareBinaries, path)
						}
						mu.Unlock()
					}
				}
			}
			return true
		},
	})
	idx.Stats = stats

	hostIndexMu.Lock()
	cachedHostIdx = idx
	hostIndexMu.Unlock()
	return idx
}
