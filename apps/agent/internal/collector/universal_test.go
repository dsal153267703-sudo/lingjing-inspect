package collector

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sentinel-inspect/agent/internal/diskscan"
)

func TestParseMiddlewareVersionOutputComprehensive(t *testing.T) {
	cases := []struct {
		defaultName string
		output      string
		wantName    string
		wantVersion string
	}{
		{"nginx", "nginx version: nginx/1.24.0 (Ubuntu)", "nginx", "1.24.0"},
		{"openresty", "nginx version: openresty/1.25.3.1", "openresty", "1.25.3.1"},
		{"httpd", "Server version: Apache/2.4.58 (Unix)", "httpd", "2.4.58"},
		{"openssh", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6, OpenSSL 3.0.2 15 Mar 2022", "openssh", "8.9p1"},
		{"openssl", "OpenSSL 3.0.13 30 Jan 2024", "openssl", "3.0.13"},
		{"redis", "Redis server v=7.0.12 sha=00000000:0 malloc=jemalloc-5.2.1", "redis", "7.0.12"},
		{"mysql", "mysql  Ver 8.0.36-0ubuntu0.22.04.1 for Linux on x86_64", "mysql", "8.0.36"},
		{"mariadb", "mysqld  Ver 10.11.6-MariaDB for debian-linux-gnu", "mariadb", "10.11.6"},
		{"postgresql", "postgres (PostgreSQL) 15.6 (Debian 15.6-1)", "postgresql", "15.6"},
		{"java", "openjdk version \"17.0.10\" 2024-01-16", "java", "17.0.10"},
		{"python", "Python 3.11.8", "python", "3.11.8"},
		{"node", "v20.11.1", "node", "20.11.1"},
		{"php", "PHP 8.2.18 (cli) (built: Apr 11 2024)", "php", "8.2.18"},
		{"docker", "Docker version 26.0.1, build d260a54", "docker", "26.0.1"},
		{"haproxy", "HAProxy version 2.8.7-1 2024/03/28", "haproxy", "2.8.7-1"},
		{"caddy", "v2.7.6 h1:w0NymbG2m9PcvKWsrXO6EEkY9Ru4FJK8uQbYcev1p3A=", "caddy", "2.7.6"},
		{"grafana", "Version 10.4.1 (commit: abc123)", "grafana", "10.4.1"},
	}
	for _, tc := range cases {
		gotName, gotVer := ParseMiddlewareVersionOutput(tc.defaultName, tc.output)
		if gotName != tc.wantName || gotVer != tc.wantVersion {
			t.Errorf("ParseMiddlewareVersionOutput(%q, %q) = (%q, %q), want (%q, %q)",
				tc.defaultName, tc.output, gotName, gotVer, tc.wantName, tc.wantVersion)
		}
	}
}

func makeNestedJarBytes(t *testing.T, groupID, artifactID, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("META-INF/maven/" + groupID + "/" + artifactID + "/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("groupId=" + groupID + "\nartifactId=" + artifactID + "\nversion=" + version + "\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseJARDeepFatJarAndTomcat(t *testing.T) {
	dir := t.TempDir()
	fatJarPath := filepath.Join(dir, "app.jar")
	f, err := os.Create(fatJarPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)

	mf, err := zw.Create("META-INF/MANIFEST.MF")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mf.Write([]byte("Manifest-Version: 1.0\r\nImplementation-Title: demo-oa\r\nImplementation-Version: 3.1.0\r\nSpring-Boot-Version: 2.7.14\r\n"))

	nested1, err := zw.Create("BOOT-INF/lib/log4j-core-2.14.1.jar")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = nested1.Write(makeNestedJarBytes(t, "org.apache.logging.log4j", "log4j-core", "2.14.1"))

	nested2, err := zw.Create("BOOT-INF/lib/fastjson-1.2.80.jar")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = nested2.Write(makeNestedJarBytes(t, "com.alibaba", "fastjson", "1.2.80"))

	tcInfo, err := zw.Create("org/apache/catalina/util/ServerInfo.properties")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tcInfo.Write([]byte("server.info=Apache Tomcat/9.0.85\nserver.number=9.0.85.0\n"))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	comps, err := ParseJARDeep(fatJarPath)
	if err != nil {
		t.Fatalf("ParseJARDeep failed: %v", err)
	}
	seen := map[string]string{}
	for _, c := range comps {
		seen[strings.ToLower(c.Name)] = c.Version
	}
	for name, wantVer := range map[string]string{
		"spring-boot":   "2.7.14",
		"log4j-core":    "2.14.1",
		"fastjson":      "1.2.80",
		"apache-tomcat": "9.0.85.0",
	} {
		if got, ok := seen[name]; !ok || !strings.HasPrefix(got, strings.TrimSuffix(wantVer, ".0")) {
			t.Errorf("missing or wrong %s in fat JAR: got %q (all=%v)", name, got, seen)
		}
	}
}

func TestParseMultiEcosystemFrameworksAndOS(t *testing.T) {
	// Python dist-info & requirements.txt
	pyComp, ok := ParsePythonDistInfo(strings.NewReader("Metadata-Version: 2.1\nName: Django\nVersion: 4.2.10\n"), "/venv/django")
	if !ok || pyComp.Name != "django" || pyComp.Version != "4.2.10" || pyComp.Ecosystem != "pypi" {
		t.Fatalf("unexpected python dist-info: %#v ok=%v", pyComp, ok)
	}
	reqComps := ParseRequirementsTxt(strings.NewReader("# comment\nfastapi==0.109.2\nflask==2.3.3\nurllib3>=1.26\n"), "/app/requirements.txt")
	if len(reqComps) != 2 || reqComps[0].Name != "fastapi" || reqComps[0].Version != "0.109.2" || reqComps[1].Name != "flask" {
		t.Fatalf("unexpected requirements.txt parse: %#v", reqComps)
	}

	// npm package-lock.json
	lockJSON := `{"packages":{"":{"name":"portal","version":"1.0.0"},"node_modules/next":{"version":"14.1.0"},"node_modules/express":{"version":"4.18.2"}}}`
	npmComps, err := ParsePackageLockJSON(strings.NewReader(lockJSON), "/srv/web/package-lock.json")
	if err != nil || len(npmComps) < 2 {
		t.Fatalf("unexpected package-lock.json parse: err=%v comps=%#v", err, npmComps)
	}

	// PHP composer.lock & WordPress
	composerJSON := `{"packages":[{"name":"laravel/framework","version":"v10.45.0"},{"name":"topthink/framework","version":"6.1.2"}]}`
	phpComps, err := ParseComposerLock(strings.NewReader(composerJSON), "/var/www/composer.lock")
	if err != nil || len(phpComps) != 2 || phpComps[0].Version != "10.45.0" {
		t.Fatalf("unexpected composer.lock parse: err=%v comps=%#v", err, phpComps)
	}
	wp, ok := ParseWordPressVersion(strings.NewReader("<?php\n$wp_version = '6.4.3';\n"), "/var/www/wp-includes/version.php")
	if !ok || wp.Name != "wordpress" || wp.Version != "6.4.3" {
		t.Fatalf("unexpected WordPress version parse: %#v ok=%v", wp, ok)
	}

	// .NET deps.json
	depsJSON := `{"libraries":{"Newtonsoft.Json/13.0.3":{"type":"package"},"MyApp/1.0.0":{"type":"project"}}}`
	dotnetComps, err := ParseDotnetDepsJSON(strings.NewReader(depsJSON), "/app/MyApp.deps.json")
	foundNewtonsoft := false
	for _, c := range dotnetComps {
		if c.Name == "Newtonsoft.Json" && c.Version == "13.0.3" && c.Ecosystem == "nuget" {
			foundNewtonsoft = true
		}
	}
	if err != nil || !foundNewtonsoft {
		t.Fatalf("unexpected deps.json parse: err=%v comps=%#v", err, dotnetComps)
	}

	// Ruby Gemfile.lock
	gemLock := "GEM\n  specs:\n    rails (7.1.3.2)\n      actionpack (= 7.1.3.2)\n    puma (6.4.2)\nPLATFORMS\n  ruby\n"
	gemComps := ParseGemfileLock(strings.NewReader(gemLock), "/app/Gemfile.lock")
	if len(gemComps) != 2 || gemComps[0].Name != "rails" || gemComps[0].Version != "7.1.3.2" {
		t.Fatalf("unexpected Gemfile.lock parse: %#v", gemComps)
	}

	// Linux os-release & proc/version
	osComps := ParseOSRelease("ID=kylin\nVERSION_ID=\"V10\"\nPRETTY_NAME=\"Kylin Linux Advanced Server V10\"\n")
	if len(osComps) == 0 || osComps[0].Ecosystem != "os_distro" || osComps[0].Version != "V10" {
		t.Fatalf("unexpected os-release parse: %#v", osComps)
	}
	kernComps := ParseLinuxProcVersion("Linux version 5.15.0-91-generic (buildd@lcy02)")
	if len(kernComps) != 1 || kernComps[0].Name != "linux-kernel" || kernComps[0].Version != "5.15.0-91-generic" {
		t.Fatalf("unexpected proc/version parse: %#v", kernComps)
	}
}

func TestSearchInventoryReturnsStructuredJSON(t *testing.T) {
	// Scope full-disk roots to a temp dir in unit test so it runs in <100ms while verifying custom-path EDR discovery.
	root := t.TempDir()
	diskscan.SetRootsOverrideForTest([]string{root})
	defer diskscan.SetRootsOverrideForTest(nil)

	customJar := filepath.Join(root, "z_arbitrary_sys", "v9", "lib", "custom-erp-2.14.1.jar")
	if err := os.MkdirAll(filepath.Dir(customJar), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customJar, makeNestedJarBytes(t, "org.apache.logging.log4j", "log4j-core", "2.14.1"), 0o600); err != nil {
		t.Fatal(err)
	}

	raw, err := SearchInventory(context.Background(), "log4j-core", false)
	if err != nil {
		t.Fatalf("SearchInventory failed: %v", err)
	}
	var payload struct {
		Keywords     []string    `json:"keywords"`
		MatchedCount int         `json:"matchedCount"`
		Matches      []Component `json:"matches"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("SearchInventory output not valid JSON: %v", err)
	}
	if len(payload.Keywords) != 1 || payload.Keywords[0] != "log4j-core" || payload.MatchedCount < 1 {
		t.Fatalf("expected full-disk SearchInventory to discover custom-path JAR, got: %s", string(raw))
	}
}

func makeNestedTomcatJarBytes(t *testing.T, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("org/apache/catalina/util/ServerInfo.properties")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("server.info=Apache Tomcat/" + version + "\nserver.number=" + version + ".0\n"))
	pm, err := zw.Create("META-INF/maven/org.apache.tomcat.embed/tomcat-embed-core/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pm.Write([]byte("groupId=org.apache.tomcat.embed\nartifactId=tomcat-embed-core\nversion=" + version + "\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseJARDeepLargeStoredSpringBootAndShadedUberJar(t *testing.T) {
	dir := t.TempDir()

	// 1. Realistic Spring Boot Fat JAR with 35 STORED nested JARs (total > 12 MiB!)
	// to prove the zero-copy SectionReader path never truncates at the old 8 MiB ceiling.
	fatJarPath := filepath.Join(dir, "erp-platform.jar")
	f, err := os.Create(fatJarPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	mf, _ := zw.Create("META-INF/MANIFEST.MF")
	_, _ = mf.Write([]byte("Manifest-Version: 1.0\r\nSpring-Boot-Version: 3.2.4\r\n"))

	// Write 30 padded ~450 KiB stored nested JARs (~13.5 MiB total) + embedded Tomcat + target vulnerable JAR at #32.
	pad := bytes.Repeat([]byte("A"), 450<<10)
	for i := 0; i < 30; i++ {
		var inner bytes.Buffer
		izw := zip.NewWriter(&inner)
		pw, _ := izw.CreateHeader(&zip.FileHeader{Name: "data.bin", Method: zip.Store})
		_, _ = pw.Write(pad)
		pom, _ := izw.Create("META-INF/maven/com.example/lib-mod/pom.properties")
		_, _ = pom.Write([]byte("groupId=com.example\nartifactId=lib-mod-" + string(rune('a'+(i%26))) + "\nversion=1.0." + string(rune('0'+(i%10))) + "\n"))
		_ = izw.Close()
		w, _ := zw.CreateHeader(&zip.FileHeader{Name: "BOOT-INF/lib/lib-mod-" + string(rune('a'+(i%26))) + "-1.0.0.jar", Method: zip.Store})
		_, _ = w.Write(inner.Bytes())
	}

	// Stored embedded Tomcat JAR after 13.5 MiB of preceding libs
	tcW, _ := zw.CreateHeader(&zip.FileHeader{Name: "BOOT-INF/lib/tomcat-embed-core-10.1.18.jar", Method: zip.Store})
	_, _ = tcW.Write(makeNestedTomcatJarBytes(t, "10.1.18"))

	// Stored Log4j2 JAR after 13.5 MiB of preceding libs
	l4jW, _ := zw.CreateHeader(&zip.FileHeader{Name: "BOOT-INF/lib/log4j-core-2.14.1.jar", Method: zip.Store})
	_, _ = l4jW.Write(makeNestedJarBytes(t, "org.apache.logging.log4j", "log4j-core", "2.14.1"))

	// BOOT-INF/classpath.idx entry for a library only listed in classpath index
	idxW, _ := zw.Create("BOOT-INF/classpath.idx")
	_, _ = idxW.Write([]byte("- \"BOOT-INF/lib/spring-webmvc-5.3.18.RELEASE.jar\"\n"))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	comps, err := ParseJARDeep(fatJarPath)
	if err != nil {
		t.Fatalf("ParseJARDeep on >13MiB stored Fat JAR failed: %v", err)
	}
	found := map[string]string{}
	foundPaths := map[string]string{}
	for _, c := range comps {
		found[strings.ToLower(c.Name)] = c.Version
		foundPaths[strings.ToLower(c.Name)] = c.InstallPath
	}
	for name, wantVer := range map[string]string{
		"spring-boot":       "3.2.4",
		"tomcat-embed-core": "10.1.18",
		"apache-tomcat":     "10.1.18.0",
		"log4j-core":        "2.14.1",
		"spring-webmvc":     "5.3.18.RELEASE",
	} {
		if got := found[name]; got != wantVer {
			t.Errorf("large Fat JAR missing or wrong %s: got %q, want %q", name, got, wantVer)
		}
	}
	if !strings.Contains(foundPaths["log4j-core"], "BOOT-INF/lib/log4j-core-2.14.1.jar") ||
		!strings.Contains(foundPaths["log4j-core"], "org.apache.logging.log4j:log4j-core") {
		t.Errorf("expected Fat JAR inner path + groupId in InstallPath, got %q", foundPaths["log4j-core"])
	}

	// 2. Flattened & stripped Shaded Uber JAR (multiple pom.properties + stripped class fingerprints).
	shadedPath := filepath.Join(dir, "shaded-worker.jar")
	sf, err := os.Create(shadedPath)
	if err != nil {
		t.Fatal(err)
	}
	szw := zip.NewWriter(sf)
	p1, _ := szw.Create("META-INF/maven/org.apache.shiro/shiro-core/pom.properties")
	_, _ = p1.Write([]byte("groupId=org.apache.shiro\nartifactId=shiro-core\nversion=1.9.0\n"))
	// Stripped fastjson & log4j JndiLookup classes with NO pom.properties
	c1, _ := szw.Create("org/apache/logging/log4j/core/lookup/JndiLookup.class")
	_, _ = c1.Write([]byte{0xCA, 0xFE, 0xBA, 0xBE})
	c2, _ := szw.Create("com/alibaba/fastjson/JSON.class")
	_, _ = c2.Write([]byte{0xCA, 0xFE, 0xBA, 0xBE})
	_ = szw.Close()
	_ = sf.Close()

	shadedComps, err := ParseJARDeep(shadedPath)
	if err != nil {
		t.Fatalf("ParseJARDeep on shaded JAR failed: %v", err)
	}
	shadedMap := map[string]string{}
	for _, c := range shadedComps {
		shadedMap[strings.ToLower(c.Name)] = c.Version
	}
	if shadedMap["shiro-core"] != "1.9.0" {
		t.Errorf("expected shiro-core 1.9.0 in shaded JAR, got %v", shadedMap)
	}
	if shadedMap["log4j-jndi-lookup"] != "present" {
		t.Errorf("expected log4j-jndi-lookup fingerprint in shaded JAR, got %v", shadedMap)
	}
	if shadedMap["fastjson"] != "shaded-detected" {
		t.Errorf("expected fastjson shaded-detected fingerprint, got %v", shadedMap)
	}
}

func TestSplitWindowsCommandLine(t *testing.T) {
	cmd := `"C:\Program Files\Java\jdk-17\bin\java.exe" -Xms512m -Dloader.path="D:\app\ext libs" -jar "D:\deploy\my erp\app.jar" --spring.profiles.active=prod`
	args := SplitWindowsCommandLine(cmd)
	want := []string{
		`C:\Program Files\Java\jdk-17\bin\java.exe`,
		`-Xms512m`,
		`-Dloader.path=D:\app\ext libs`,
		`-jar`,
		`D:\deploy\my erp\app.jar`,
		`--spring.profiles.active=prod`,
	}
	if len(args) != len(want) {
		t.Fatalf("SplitWindowsCommandLine len=%d want %d: %#v", len(args), len(want), args)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Errorf("arg[%d] = %q, want %q", i, args[i], want[i])
		}
	}
}
