package executor

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"sentinel-inspect/agent/internal/diskscan"
)

func TestReadOnlyProbeParameterAllowlist(t *testing.T) {
	for _, valid := range []struct {
		key    string
		params map[string]any
	}{
		{"process_cmdlines", map[string]any{}},
		{"service_version", map[string]any{"service": "os"}},
		{"config_grep", map[string]any{"config": "os-version", "pattern": "ProductName"}},
		{"port_listen_check", map[string]any{}},
		{"port_listen_check", map[string]any{"port": float64(8443)}},
	} {
		if valid.key == "config_grep" && runtime.GOOS == "linux" {
			valid.params["config"] = "os-release"
		}
		if !AllowedProbe(valid.key, valid.params) {
			t.Fatalf("denied valid probe %q: %#v", valid.key, valid.params)
		}
	}
	for _, invalid := range []struct {
		key    string
		params map[string]any
	}{
		{"shell_exec", map[string]any{}},
		{"process_cmdlines", map[string]any{"command": "sh"}},
		{"service_version", map[string]any{"service": "../../bin/sh"}},
		{"config_grep", map[string]any{"config": "../../etc/shadow", "pattern": "."}},
		{"config_grep", map[string]any{"config": "os-release", "pattern": "["}},
		{"port_listen_check", map[string]any{"port": float64(65536)}},
		{"port_listen_check", map[string]any{"host": "192.0.2.1"}},
	} {
		if AllowedProbe(invalid.key, invalid.params) {
			t.Fatalf("allowed unsafe probe %q: %#v", invalid.key, invalid.params)
		}
		if output, err := ExecuteProbe(context.Background(), invalid.key, invalid.params, 1000); err == nil || output != nil {
			t.Fatalf("executed unsafe probe %q", invalid.key)
		}
	}
}

func TestReadOnlyProbeBoundsAndRedaction(t *testing.T) {
	for _, timeout := range []int{0, -1, 300001} {
		if output, err := ExecuteProbe(context.Background(), "service_version", map[string]any{"service": "os"}, timeout); err == nil || output != nil {
			t.Fatalf("accepted timeout %d", timeout)
		}
	}
	data := []byte("VERSION=1\npassword=fixture-secret\nID=kylin\n")
	got := matchingProbeLines(data, regexp.MustCompile("."))
	if !bytes.Contains(got, []byte("<redacted>")) || bytes.Contains(got, []byte("fixture-secret")) {
		t.Fatalf("config output leaked sensitive line: %q", got)
	}
	command := redactProbeLines([]byte("100 /usr/bin/ps\n101 --token fixture\n"))
	if !bytes.Contains(command, []byte("<redacted>")) || bytes.Contains(command, []byte("fixture")) {
		t.Fatalf("cmdline output leaked sensitive line: %q", command)
	}
	for _, fixture := range []struct {
		goos  string
		lines string
	}{
		{"linux", "tcp LISTEN 0 128 0.0.0.0:80 0.0.0.0:*\ntcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\nudp UNCONN 0 0 0.0.0.0:80 0.0.0.0:*\n"},
		{"windows", "TCP 0.0.0.0:80 0.0.0.0:0 LISTENING 12\nTCP 0.0.0.0:8080 0.0.0.0:0 LISTENING 13\nTCP 0.0.0.0:80 192.0.2.1:0 ESTABLISHED 14\nUDP 0.0.0.0:80 *:* 15\n"},
	} {
		for _, line := range strings.Split(fixture.lines, "\n") {
			if strings.Contains(line, ":8080") && exactLocalPort(line, fixture.goos, 80) {
				t.Fatalf("port 80 matched 8080 on %s: %q", fixture.goos, line)
			}
			if strings.Contains(line, "ESTABLISHED") && exactLocalPort(line, fixture.goos, 80) {
				t.Fatalf("non-listener matched on %s: %q", fixture.goos, line)
			}
		}
		if !exactLocalPort(strings.Split(fixture.lines, "\n")[0], fixture.goos, 80) {
			t.Fatalf("port 80 listener not found on %s", fixture.goos)
		}
		udpFound := false
		for _, line := range strings.Split(fixture.lines, "\n") {
			if strings.HasPrefix(strings.ToLower(line), "udp ") && exactLocalPort(line, fixture.goos, 80) {
				udpFound = true
			}
		}
		if !udpFound {
			t.Fatalf("port 80 UDP binding not found on %s", fixture.goos)
		}
	}
	if runtime.GOOS == "windows" {
		out, err := ExecuteProbe(context.Background(), "process_cmdlines", map[string]any{}, 5000)
		if err != nil {
			t.Fatalf("native Windows process_cmdlines probe failed: %v", err)
		}
		if !bytes.Contains(out, []byte("ProcessId")) {
			t.Fatalf("unexpected Windows process probe output: %q", out)
		}
	}
}

func TestUniversalReadOnlyProbesAndSecretDenylist(t *testing.T) {
	// Valid universal probes accepted by allowlist
	for _, valid := range []struct {
		key    string
		params map[string]any
	}{
		{"software_inventory_search", map[string]any{"query": "geoserver,log4j,KB5034441", "includeKb": true}},
		{"service_version", map[string]any{"service": "nginx"}},
		{"service_version", map[string]any{"service": "tomcat"}},
		{"service_version", map[string]any{"service": "redis"}},
		{"service_version", map[string]any{"service": "nacos"}},
		{"service_version", map[string]any{"service": "windows_kb"}},
		{"service_version", map[string]any{"service": "kernel"}},
		{"config_audit", map[string]any{"target": "sshd", "pattern": `^\s*PermitRootLogin\s+no\b`, "expect": "must_match"}},
		{"config_audit", map[string]any{"target": "nginx", "pattern": `server_tokens\s+off`, "expect": "must_match"}},
		{"file_indicator_check", map[string]any{"root": "full_disk", "filename": "*log4j*.jar", "maxDepth": float64(24)}},
		{"file_indicator_check", map[string]any{"root": "webroot", "filename": "*ecology*.jsp", "maxDepth": float64(4)}},
		{"port_listen_check", map[string]any{"port": float64(6379), "publicOnly": true}},
		{"process_cmdlines", map[string]any{"filter": "log4j|tomcat"}},
	} {
		if !AllowedProbe(valid.key, valid.params) {
			t.Fatalf("denied valid universal probe %q: %#v", valid.key, valid.params)
		}
	}

	// Secret files, path traversal, arbitrary commands, and out-of-bounds params MUST be rejected
	for _, unsafe := range []struct {
		key    string
		params map[string]any
	}{
		{"software_inventory_search", map[string]any{"query": ""}},
		{"software_inventory_search", map[string]any{"query": "nginx", "cmd": "whoami"}},
		{"config_audit", map[string]any{"target": "shadow", "pattern": "."}},
		{"config_audit", map[string]any{"target": "id_rsa", "pattern": "."}},
		{"config_audit", map[string]any{"target": "secrets.env", "pattern": "."}},
		{"config_audit", map[string]any{"target": "../etc/passwd", "pattern": "."}},
		{"config_audit", map[string]any{"target": "nginx", "pattern": "[", "expect": "must_match"}},
		{"config_audit", map[string]any{"target": "nginx", "pattern": "server_tokens", "expect": "write"}},
		{"file_indicator_check", map[string]any{"root": "/", "filename": "*.jsp"}},
		{"file_indicator_check", map[string]any{"root": "etc", "filename": "shadow"}},
		{"file_indicator_check", map[string]any{"root": "webroot", "filename": "*.key"}},
		{"file_indicator_check", map[string]any{"root": "webroot", "filename": "../etc/shadow"}},
		{"file_indicator_check", map[string]any{"root": "webroot", "filename": "*.jsp", "maxDepth": float64(33)}},
		{"port_listen_check", map[string]any{"port": float64(80), "publicOnly": "yes"}},
		{"process_cmdlines", map[string]any{"filter": "["}},
	} {
		if AllowedProbe(unsafe.key, unsafe.params) {
			t.Fatalf("allowed unsafe universal probe %q: %#v", unsafe.key, unsafe.params)
		}
		if out, err := ExecuteProbe(context.Background(), unsafe.key, unsafe.params, 1000); err == nil || out != nil {
			t.Fatalf("executed unsafe universal probe %q: %#v", unsafe.key, unsafe.params)
		}
	}

	// Verify IsDeniedSecretPath directly across Unix & Windows secret paths
	for _, secretPath := range []string{
		"/etc/shadow",
		"/root/.ssh/id_rsa",
		"/app/.env",
		"/etc/nginx/ssl/server.key",
		"/opt/tomcat/keystore.jks",
		`C:\Windows\System32\config\SAM`,
		`C:\Windows\NTDS\ntds.dit`,
	} {
		if !IsDeniedSecretPath(secretPath) {
			t.Fatalf("expected IsDeniedSecretPath(%q) = true", secretPath)
		}
	}
	if IsDeniedSecretPath("/etc/nginx/nginx.conf") || IsDeniedSecretPath("/etc/ssh/sshd_config") {
		t.Fatalf("falsely denied benign config path")
	}

	// Verify public-vs-loopback bind classification
	if isPublicBindLine("TCP 127.0.0.1:6379 0.0.0.0:0 LISTENING 100", "windows") {
		t.Fatalf("loopback Windows bind classified as public")
	}
	if !isPublicBindLine("TCP 0.0.0.0:6379 0.0.0.0:0 LISTENING 100", "windows") {
		t.Fatalf("0.0.0.0 Windows bind not classified as public")
	}
	if isPublicBindLine("tcp LISTEN 0 128 127.0.0.1:6379 0.0.0.0:*", "linux") {
		t.Fatalf("loopback Linux bind classified as public")
	}
	if !isPublicBindLine("tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*", "linux") {
		t.Fatalf("0.0.0.0 Linux bind not classified as public")
	}
}

func TestReadConfigInsideFatJarRedactsSecretsAndFindsActuator(t *testing.T) {
	dir := t.TempDir()
	jarPath := filepath.Join(dir, "billing-service.jar")
	f, err := os.Create(jarPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("BOOT-INF/classes/application.yml")
	_, _ = w.Write([]byte(
		"server:\n  port: 8080\n" +
			"spring:\n  datasource:\n    password: SuperSecretDbPass123\n" +
			"management:\n  endpoints:\n    web:\n      exposure:\n        include: \"*\"\n",
	))
	_ = zw.Close()
	_ = f.Close()

	matches := readConfigInsideFatJar(jarPath, "application.yml", regexp.MustCompile(`include:\s*"\*"|password`))
	if len(matches) != 1 {
		t.Fatalf("expected 1 embedded config file match, got %d", len(matches))
	}
	if !strings.HasSuffix(matches[0].path, "!BOOT-INF/classes/application.yml") {
		t.Fatalf("unexpected embedded path: %q", matches[0].path)
	}
	joined := strings.Join(matches[0].lines, "\n")
	if strings.Contains(joined, "SuperSecretDbPass123") {
		t.Fatalf("embedded Fat JAR config leaked plaintext password: %q", joined)
	}
	if !strings.Contains(joined, "<redacted>") || !strings.Contains(joined, `include: "*"`) {
		t.Fatalf("expected redacted password + actuator line, got: %q", joined)
	}
}

func TestRound2HardeningQuotedJarPathsSecretRedactionAndCorruptZip(t *testing.T) {
	// 1. Windows quoted -jar path containing spaces must be extracted intact
	got := extractJarArgFromCmdline(`"C:\Program Files\Java\jdk-17\bin\java.exe" -Xmx2g -jar "C:\Program Files\My App\order-service.jar" --spring.profiles.active=prod`)
	if got != `C:\Program Files\My App\order-service.jar` {
		t.Fatalf("expected quoted Windows JAR path with spaces, got %q", got)
	}

	// 2. Expanded credential redaction (JDBC URI, Redis requirepass, Bearer token)
	for _, secretLine := range []string{
		"url: jdbc:mysql://dbadmin:Sup3rS3cret!@10.0.0.8:3306/orders",
		"requirepass MyRedisAuth999",
		"Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		"db_pwd: HiddenValue123",
	} {
		redacted := string(redactProbeLines([]byte(secretLine)))
		if !strings.Contains(redacted, "<redacted>") || strings.Contains(redacted, "Sup3rS3cret") || strings.Contains(redacted, "MyRedisAuth999") || strings.Contains(redacted, "eyJhbGci") || strings.Contains(redacted, "HiddenValue123") {
			t.Fatalf("failed to redact sensitive line %q -> %q", secretLine, redacted)
		}
	}

	// 3. Expanded secret path blocklist (truststore, keytab, .p8, .ppk)
	for _, secretPath := range []string{"truststore.jks", "/etc/krb5.keytab", "apple_push.p8", "deploy.ppk"} {
		if !IsDeniedSecretPath(secretPath) {
			t.Fatalf("expected IsDeniedSecretPath(%q) = true", secretPath)
		}
	}

	// 4. Corrupt/truncated Fat JAR must never panic
	corrupt := filepath.Join(t.TempDir(), "corrupt.jar")
	_ = os.WriteFile(corrupt, []byte("PK\x03\x04truncated-garbage"), 0o600)
	if res := readConfigInsideFatJar(corrupt, "application.yml", regexp.MustCompile(`port`)); len(res) != 0 {
		t.Fatalf("expected nil/empty result for corrupt jar, got %v", res)
	}
	if comps := quickInspectJarTitle(corrupt); len(comps) != 0 {
		t.Fatalf("expected nil/empty components for corrupt jar, got %v", comps)
	}
}

func TestFullDiskFileIndicatorAndConfigAuditDiscoverArbitraryPaths(t *testing.T) {
	root := t.TempDir()
	diskscan.SetRootsOverrideForTest([]string{root})
	defer diskscan.SetRootsOverrideForTest(nil)

	// Plant a webshell & custom nginx.conf deep inside an arbitrary non-standard directory tree
	jspPath := filepath.Join(root, "u01", "custom_erp", "node01", "releases", "v4", "upload_backdoor.jsp")
	nginxConf := filepath.Join(root, "biz_gw", "edge_proxy", "conf", "nginx.conf")
	secretEnv := filepath.Join(root, "u01", "custom_erp", "secret.env")
	for _, p := range []string{jspPath, nginxConf, secretEnv} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(jspPath, []byte("<% Runtime.getRuntime().exec(request.getParameter(\"c\")); %>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nginxConf, []byte("http {\n  autoindex on;\n  proxy_pass http://admin:SecretPass99@10.0.0.2;\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretEnv, []byte("DB_PASS=TopSecret123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := ExecuteProbe(context.Background(), "file_indicator_check", map[string]any{
		"root":           "full_disk",
		"filename":       "*backdoor*.jsp",
		"contentPattern": "Runtime\\.getRuntime",
		"maxDepth":       float64(16),
	}, 15000)
	if err != nil {
		t.Fatalf("full_disk file_indicator_check failed: %v", err)
	}
	text := string(out)
	if !strings.Contains(text, `"scanMode":"full_disk"`) || !strings.Contains(text, "upload_backdoor.jsp") {
		t.Fatalf("expected full_disk probe to find arbitrary custom path JSP, got: %s", text)
	}

	cfgOut, err := ExecuteProbe(context.Background(), "config_audit", map[string]any{
		"target":  "nginx",
		"pattern": "autoindex\\s+on",
		"expect":  "must_not_match",
	}, 15000)
	if err != nil {
		t.Fatalf("full_disk config_audit failed: %v", err)
	}
	cfgText := string(cfgOut)
	if !strings.Contains(cfgText, `"status":"non_compliant"`) || !strings.Contains(cfgText, "edge_proxy") {
		t.Fatalf("expected config_audit to discover custom-path nginx.conf, got: %s", cfgText)
	}
	if strings.Contains(cfgText, "SecretPass99") {
		t.Fatalf("config_audit leaked credential: %s", cfgText)
	}

	// Verify legacy root alias ("webroot") ALSO falls back to full-disk silent discovery
	// so subjective rules never miss arbitrary custom enterprise paths!
	legacyOut, err := ExecuteProbe(context.Background(), "file_indicator_check", map[string]any{
		"root":     "webroot",
		"filename": "*backdoor*.jsp",
		"maxDepth": float64(24),
	}, 15000)
	if err != nil {
		t.Fatalf("legacy-alias prioritized full-disk probe failed: %v", err)
	}
	if !strings.Contains(string(legacyOut), `"scanMode":"full_disk_prioritized"`) || !strings.Contains(string(legacyOut), "upload_backdoor.jsp") {
		t.Fatalf("expected legacy alias probe to still discover deep custom path via full-disk sweep, got: %s", string(legacyOut))
	}

	// Verify config_grep nginx-conf also works via full-disk fallback across all OSes
	grepOut, err := ExecuteProbe(context.Background(), "config_grep", map[string]any{
		"config":  "nginx-conf",
		"pattern": "autoindex",
	}, 15000)
	if err != nil {
		t.Fatalf("config_grep full-disk fallback failed: %v", err)
	}
	if !strings.Contains(string(grepOut), "autoindex on") {
		t.Fatalf("expected config_grep to find custom-path nginx.conf, got: %s", string(grepOut))
	}
}
