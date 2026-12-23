package collector

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentinel-inspect/agent/internal/executor"
)

func TestParseSafeRuntimeEnvDiscardsSecrets(t *testing.T) {
	raw := []byte(strings.Join([]string{
		"CATALINA_HOME=/opt/apache-tomcat-9.0.85",
		"VIRTUAL_ENV=/srv/django-app/.venv",
		"DB_PASSWORD=super-secret-db-pass",
		"API_KEY=sk-live-secret",
		"JWT_SECRET=dont-leak",
		"PYTHONPATH=/srv/django-app/src",
	}, "\x00"))
	env := ParseSafeRuntimeEnv(raw)
	if env["CATALINA_HOME"] != "/opt/apache-tomcat-9.0.85" {
		t.Fatalf("missing CATALINA_HOME: %+v", env)
	}
	if env["VIRTUAL_ENV"] != "/srv/django-app/.venv" {
		t.Fatalf("missing VIRTUAL_ENV: %+v", env)
	}
	if env["PYTHONPATH"] != "/srv/django-app/src" {
		t.Fatalf("missing PYTHONPATH: %+v", env)
	}
	for _, forbidden := range []string{"DB_PASSWORD", "API_KEY", "JWT_SECRET"} {
		if _, leaked := env[forbidden]; leaked {
			t.Fatalf("secret env var %s must never be captured", forbidden)
		}
	}
}

func TestParseProcMapsJARs(t *testing.T) {
	sample := `
7f001000-7f002000 r--s 00000000 08:01 101 /opt/erp/lib/spring-boot-2.7.10.jar
7f002000-7f003000 r--s 00000000 08:01 101 /opt/erp/lib/spring-boot-2.7.10.jar
7f003000-7f004000 r--s 00000000 08:01 102 /opt/erp/lib/deleted-old.jar (deleted)
7f004000-7f005000 r-xp 00000000 08:01 103 /usr/lib/x86_64-linux-gnu/libc.so.6
7f005000-7f006000 r--s 00000000 08:01 104 /srv/tomcat/webapps/portal.war
`
	jars := ParseProcMapsJARs(strings.NewReader(sample))
	if len(jars) != 2 {
		t.Fatalf("expected 2 unique live archives, got %d: %+v", len(jars), jars)
	}
	if !strings.HasSuffix(jars[0], "spring-boot-2.7.10.jar") || !strings.HasSuffix(jars[1], "portal.war") {
		t.Fatalf("unexpected mapped jars: %+v", jars)
	}
}

func TestParseIISApplicationHostConfig(t *testing.T) {
	xmlDoc := `<?xml version="1.0" encoding="UTF-8"?>
<configuration>
  <system.applicationHost>
    <sites>
      <site name="Default Web Site" id="1">
        <application path="/" applicationPool="BillingPool">
          <virtualDirectory path="/" physicalPath="%SystemDrive%\inetpub\billing-api" />
        </application>
      </site>
      <site name="OtherSite" id="2">
        <application path="/" applicationPool="OtherPool">
          <virtualDirectory path="/" physicalPath="D:\sites\other" />
        </application>
      </site>
    </sites>
  </system.applicationHost>
</configuration>`
	paths := ParseIISApplicationHostConfig(strings.NewReader(xmlDoc), "BillingPool")
	if len(paths) != 1 || !strings.HasSuffix(strings.ToLower(paths[0]), "billing-api") {
		t.Fatalf("expected billing-api physicalPath, got %+v", paths)
	}
}

func TestParseComposerInstalledJSONAndPHPSourceVersions(t *testing.T) {
	v1 := `[{"name":"topthink/framework","version":"v6.0.14"}]`
	c1, err := ParseComposerInstalledJSON(strings.NewReader(v1), "/var/www/app/vendor/composer/installed.json")
	if err != nil || len(c1) != 1 || c1[0].Name != "topthink/framework" || c1[0].Version != "6.0.14" {
		t.Fatalf("composer v1 failed: %+v err=%v", c1, err)
	}
	v2 := `{"packages":[{"name":"laravel/framework","version":"v10.48.12"}]}`
	c2, err := ParseComposerInstalledJSON(strings.NewReader(v2), "/var/www/app/vendor/composer/installed.json")
	if err != nil || len(c2) != 1 || c2[0].Name != "laravel/framework" || c2[0].Version != "10.48.12" {
		t.Fatalf("composer v2 failed: %+v err=%v", c2, err)
	}

	tmp := t.TempDir()
	tpFile := filepath.Join(tmp, "vendor", "topthink", "framework", "src", "think", "App.php")
	if err := os.MkdirAll(filepath.Dir(tpFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tpFile, []byte("<?php class App { const VERSION = '6.1.3'; }"), 0o644); err != nil {
		t.Fatal(err)
	}
	larFile := filepath.Join(tmp, "vendor", "laravel", "framework", "src", "Illuminate", "Foundation", "Application.php")
	if err := os.MkdirAll(filepath.Dir(larFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(larFile, []byte("<?php class Application { const VERSION = '11.2.1'; }"), 0o644); err != nil {
		t.Fatal(err)
	}
	srcComps := ParsePHPFrameworkSourceVersion(tmp)
	found := map[string]string{}
	for _, c := range srcComps {
		found[c.Name] = c.Version
	}
	if found["thinkphp"] != "6.1.3" || found["laravel"] != "11.2.1" {
		t.Fatalf("unexpected PHP source versions: %+v", found)
	}
}

func TestParsePythonAndNodeLiveLockfiles(t *testing.T) {
	tmp := t.TempDir()
	poetry := `
[[package]]
name = "Django"
version = "4.2.11"

[[package]]
name = "fastapi"
version = "0.111.0"
`
	if err := os.WriteFile(filepath.Join(tmp, "poetry.lock"), []byte(poetry), 0o644); err != nil {
		t.Fatal(err)
	}
	pyComps := ParsePythonPyprojectAndPoetryLock(tmp)
	pyMap := map[string]string{}
	for _, c := range pyComps {
		pyMap[c.Name] = c.Version
	}
	if pyMap["django"] != "4.2.11" || pyMap["fastapi"] != "0.111.0" {
		t.Fatalf("unexpected python poetry.lock components: %+v", pyMap)
	}

	pnpm := `lockfileVersion: '9.0'
packages:
  express@4.19.2:
    resolution: {integrity: sha512-xxx}
  '@nestjs/core@10.3.8':
    resolution: {integrity: sha512-yyy}
`
	if err := os.WriteFile(filepath.Join(tmp, "pnpm-lock.yaml"), []byte(pnpm), 0o644); err != nil {
		t.Fatal(err)
	}
	yarn := `
next@^14.2.3:
  version "14.2.5"
`
	if err := os.WriteFile(filepath.Join(tmp, "yarn.lock"), []byte(yarn), 0o644); err != nil {
		t.Fatal(err)
	}
	nodeComps := ParseNodeLockAndModules(tmp)
	nodeMap := map[string]string{}
	for _, c := range nodeComps {
		nodeMap[c.Name] = c.Version
	}
	if nodeMap["express"] != "4.19.2" || nodeMap["@nestjs/core"] != "10.3.8" || nodeMap["next"] != "14.2.5" {
		t.Fatalf("unexpected node lockfile components: %+v", nodeMap)
	}
}

func TestSearchInventoryZeroDowntimeMetadataAndFrameworkAliases(t *testing.T) {
	for _, alias := range []string{"spring-boot", "struts2", "log4j2", "django", "fastapi", "thinkphp", "laravel", "aspnetcore", "gin"} {
		if !executor.AllowedServiceAliases[alias] {
			t.Fatalf("expected live framework alias %q to be allowlisted", alias)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	raw, err := SearchInventory(ctx, "nonexistent-probe-marker-xyz", false)
	if err != nil {
		t.Fatalf("SearchInventory failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid SearchInventory JSON: %v", err)
	}
	if doc["zeroDowntime"] != true {
		t.Fatalf("expected zeroDowntime=true, got %+v", doc["zeroDowntime"])
	}
	if doc["inspectionMode"] != "live_readonly_process_introspection" {
		t.Fatalf("unexpected inspectionMode: %+v", doc["inspectionMode"])
	}
}
