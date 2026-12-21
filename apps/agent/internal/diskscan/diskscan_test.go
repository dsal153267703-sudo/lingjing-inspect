package diskscan

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestFullDiskScanDiscoversArbitraryCustomPathsAndBlocksSecrets(t *testing.T) {
	root := t.TempDir()
	SetRootsOverrideForTest([]string{root})
	defer SetRootsOverrideForTest(nil)

	// Deep non-standard enterprise paths (zero hardcoded folder names!)
	deepJar := filepath.Join(root, "u01", "bank_core", "releases", "2026", "v3", "payment-svc.jar")
	deepNginxConf := filepath.Join(root, "biz", "gateway_x", "custom_nginx", "conf", "nginx.conf")
	deepLock := filepath.Join(root, "z_portal", "frontend", "package-lock.json")
	deepReq := filepath.Join(root, "ml_svc", "requirements.txt")
	deepComposer := filepath.Join(root, "erp_php", "composer.lock")
	deepWP := filepath.Join(root, "cms_site", "wp-includes", "version.php")
	deepDotnet := filepath.Join(root, "billing_net", "Billing.deps.json")
	deepGem := filepath.Join(root, "ops_ruby", "Gemfile.lock")
	deepCatalina := filepath.Join(root, "custom_mw", "tc9", "lib", "catalina.jar")
	// Secret files that MUST be ignored
	secretSSH := filepath.Join(root, "users", "ops", ".ssh", "id_rsa")
	secretKey := filepath.Join(root, "biz", "gateway_x", "ssl", "server.key")
	secretEnv := filepath.Join(root, "u01", "bank_core", "prod.env")

	for _, p := range []string{
		deepJar, deepNginxConf, deepLock, deepReq, deepComposer,
		deepWP, deepDotnet, deepGem, deepCatalina,
		secretSSH, secretKey, secretEnv,
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	idx := BuildHostIndex(context.Background(), nil, 10*time.Second)
	if idx.Stats.EntriesVisited == 0 || len(idx.Stats.RootsScanned) == 0 {
		t.Fatalf("expected non-empty scan stats: %+v", idx.Stats)
	}

	containsPath := func(list []string, target string) bool {
		want := filepath.Clean(target)
		for _, item := range list {
			if filepath.Clean(item) == want {
				return true
			}
		}
		return false
	}

	if !containsPath(idx.JarArchives, deepJar) {
		t.Errorf("missed deep custom JAR %s; got %v", deepJar, idx.JarArchives)
	}
	if !containsPath(idx.ConfigFilesByBase["nginx.conf"], deepNginxConf) {
		t.Errorf("missed deep custom nginx.conf %s; got %v", deepNginxConf, idx.ConfigFilesByBase["nginx.conf"])
	}
	if !containsPath(idx.PackageLockFiles, deepLock) {
		t.Errorf("missed package-lock.json %s", deepLock)
	}
	if !containsPath(idx.RequirementsFiles, deepReq) {
		t.Errorf("missed requirements.txt %s", deepReq)
	}
	if !containsPath(idx.ComposerLockFiles, deepComposer) {
		t.Errorf("missed composer.lock %s", deepComposer)
	}
	if !containsPath(idx.WordPressVersionFiles, deepWP) {
		t.Errorf("missed wp-includes/version.php %s", deepWP)
	}
	if !containsPath(idx.DotnetDepsFiles, deepDotnet) {
		t.Errorf("missed .deps.json %s", deepDotnet)
	}
	if !containsPath(idx.GemfileLockFiles, deepGem) {
		t.Errorf("missed Gemfile.lock %s", deepGem)
	}
	if !containsPath(idx.JavaMiddlewareHomes, filepath.Join(root, "custom_mw", "tc9")) {
		t.Errorf("missed Tomcat home via catalina.jar; got %v", idx.JavaMiddlewareHomes)
	}

	// Verify WalkFullDisk never surfaces denied secret files
	var foundSecrets []string
	WalkFullDisk(context.Background(), WalkOptions{
		MaxDepth: 16,
		OnFile: func(path string, _ os.DirEntry) bool {
			low := strings.ToLower(path)
			if strings.Contains(low, "id_rsa") || strings.HasSuffix(low, ".key") || strings.HasSuffix(low, ".env") {
				foundSecrets = append(foundSecrets, path)
			}
			return true
		},
	})
	if len(foundSecrets) > 0 {
		t.Fatalf("full-disk walk exposed denied secret files: %v", foundSecrets)
	}
}

func TestLocalDiskRootsReturnsAtLeastOneDriveOrMount(t *testing.T) {
	SetRootsOverrideForTest(nil)
	roots, _ := LocalDiskRoots()
	if len(roots) == 0 {
		t.Fatalf("expected at least 1 local disk root on %s", runtime.GOOS)
	}
	if runtime.GOOS == "windows" {
		if !strings.HasSuffix(roots[0], `:\`) {
			t.Fatalf("expected Windows drive root like C:\\, got %v", roots)
		}
	} else {
		if roots[0] != "/" {
			t.Fatalf("expected Unix root /, got %v", roots)
		}
	}
}

func TestIsUnderSkippedSystemRootFiltersPseudoAndExcludedMounts(t *testing.T) {
	excluded := map[string]bool{
		"/mnt/nfs_share": true,
	}
	if !isUnderSkippedSystemRoot("/mnt/nfs_share/deep/app", excluded) {
		t.Fatalf("expected excluded mount child to be filtered from PriorityRoots")
	}
	if runtime.GOOS != "windows" {
		for _, bad := range []string{"/proc", "/proc/123/cwd", "/run/containerd/io.containerd", "/var/spool/cron", "/sys/fs"} {
			if !isUnderSkippedSystemRoot(bad, excluded) {
				t.Fatalf("expected pseudo/system priority root %q to be filtered", bad)
			}
		}
	}
	if isUnderSkippedSystemRoot("/u01/bank_core/app", excluded) {
		t.Fatalf("normal enterprise app path must not be filtered")
	}
}

func TestFullDiskDiscoversDepth20AndHiddenDevDirsWhileBlockingGitAndSecrets(t *testing.T) {
	root := t.TempDir()
	SetRootsOverrideForTest([]string{root})
	defer SetRootsOverrideForTest(nil)

	// Depth-20 arbitrary enterprise path (exceeds old maxDepth=16!)
	deepParts := []string{root, "z01", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "deep-service.jar"}
	deepJar := filepath.Join(deepParts...)
	// Hidden enterprise dependency dirs (.m2, .venv, .local) MUST be indexed
	m2Jar := filepath.Join(root, "home", "deploy", ".m2", "repository", "org", "apache", "log4j-core-2.14.1.jar")
	venvSite := filepath.Join(root, "srv", "ml", ".venv", "lib", "python3.11", "site-packages", "marker.txt")
	// VCS & secret dirs MUST remain strictly skipped
	gitJar := filepath.Join(root, "repo", ".git", "objects", "fake.jar")
	sshKey := filepath.Join(root, "home", "deploy", ".ssh", "id_ed25519")

	for _, p := range []string{deepJar, m2Jar, venvSite, gitJar, sshKey} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	idx := BuildHostIndex(context.Background(), nil, 10*time.Second)
	has := func(list []string, target string) bool {
		want := filepath.Clean(target)
		for _, item := range list {
			if filepath.Clean(item) == want {
				return true
			}
		}
		return false
	}
	if !has(idx.JarArchives, deepJar) {
		t.Errorf("missed depth-20 JAR %s", deepJar)
	}
	if !has(idx.JarArchives, m2Jar) {
		t.Errorf("missed .m2/repository JAR %s", m2Jar)
	}
	if !has(idx.SitePackagesDirs, filepath.Dir(venvSite)) {
		t.Errorf("missed .venv site-packages dir %s; got %v", filepath.Dir(venvSite), idx.SitePackagesDirs)
	}
	if has(idx.JarArchives, gitJar) {
		t.Errorf(".git subtree should have been skipped: %s", gitJar)
	}
	if runtime.GOOS == "windows" {
		if subtreeScanPriority(`D:\biz`) >= subtreeScanPriority(`C:\Windows`) {
			t.Errorf("expected non-system data drive D:\\ to sort ahead of C:\\Windows")
		}
	} else {
		if subtreeScanPriority("/u01") >= subtreeScanPriority("/usr") {
			t.Errorf("expected custom enterprise root /u01 to sort ahead of /usr")
		}
	}
}
