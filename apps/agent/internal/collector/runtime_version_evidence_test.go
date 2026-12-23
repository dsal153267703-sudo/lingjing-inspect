package collector

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func writeMetadataJar(t *testing.T, path, bootVersion, log4jVersion string) {
	t.Helper()
	var nested bytes.Buffer
	inner := zip.NewWriter(&nested)
	entry, err := inner.Create("META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=" + log4jVersion + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := inner.Close(); err != nil {
		t.Fatal(err)
	}

	var outer bytes.Buffer
	archive := zip.NewWriter(&outer)
	manifest, err := archive.Create("META-INF/MANIFEST.MF")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.Write([]byte("Manifest-Version: 1.0\nSpring-Boot-Version: " + bootVersion + "\n\n")); err != nil {
		t.Fatal(err)
	}
	nestedEntry, err := archive.Create("BOOT-INF/lib/log4j-core-" + log4jVersion + ".jar")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nestedEntry.Write(nested.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, outer.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestProcessAssociatedFrameworkVersionsRetainEveryPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "billing.jar")
	writeMetadataJar(t, path, "2.7.10", "2.17.1")
	processes := []RunningProcess{
		{PID: 1201, Name: "java", WorkDir: filepath.Dir(path), Args: []string{"java", "-jar", path}},
		{PID: 1202, Name: "java", WorkDir: filepath.Dir(path), Args: []string{"java", "-jar", path}},
	}
	matches := CollectLiveRunningFrameworks(context.Background(), processes)
	for _, nameVersion := range []struct{ name, version string }{{"spring-boot", "2.7.10"}, {"log4j-core", "2.17.1"}} {
		seen := map[int]bool{}
		for _, match := range matches {
			if match.Name != nameVersion.name || match.Version != nameVersion.version {
				continue
			}
			if match.RuntimeStatus != "running_artifact" || match.EvidenceSource != "live_java_fatjar" || match.InstallPath == "" {
				t.Fatalf("process-linked archive was mislabeled as in-memory proof: %+v", match)
			}
			seen[match.PID] = true
		}
		if !seen[1201] || !seen[1202] {
			t.Fatalf("same JAR lost one running PID for %s@%s: %+v", nameVersion.name, nameVersion.version, matches)
		}
	}
}

func TestReplacedArchiveDoesNotBecomeVerifiedLoadedVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "billing.jar")
	proc := []RunningProcess{{PID: 1301, Name: "java", WorkDir: filepath.Dir(path), Args: []string{"java", "-jar", path}}}
	writeMetadataJar(t, path, "2.7.10", "2.17.1")
	before := CollectLiveRunningFrameworks(context.Background(), proc)
	writeMetadataJar(t, path, "2.7.20", "2.17.2")
	after := CollectLiveRunningFrameworks(context.Background(), proc)
	seen := func(matches []LiveFrameworkMatch, version string) bool {
		for _, match := range matches {
			if match.Name == "spring-boot" && match.Version == version && match.RuntimeStatus == "running_artifact" {
				return true
			}
		}
		return false
	}
	if !seen(before, "2.7.10") || !seen(after, "2.7.20") {
		t.Fatalf("replacement must be reported as current archive metadata, never as verified loaded classes: before=%+v after=%+v", before, after)
	}
}

func TestTomcatHomeLibraryReportsVersionAsProcessAssociatedCandidate(t *testing.T) {
	home := t.TempDir()
	lib := filepath.Join(home, "lib")
	if err := os.MkdirAll(lib, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(lib, "catalina.jar")
	var archiveBytes bytes.Buffer
	archive := zip.NewWriter(&archiveBytes)
	entry, err := archive.Create("org/apache/catalina/util/ServerInfo.properties")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("server.number=9.0.85\n")); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, archiveBytes.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	proc := RunningProcess{
		PID: 1401, Name: "java", Env: map[string]string{"CATALINA_HOME": home},
		Args: []string{"java", "-Dcatalina.home=" + home, "org.apache.catalina.startup.Bootstrap"},
	}
	matches := CollectLiveRunningFrameworks(context.Background(), []RunningProcess{proc})
	for _, match := range matches {
		if match.Name == "apache-tomcat" && match.Version == "9.0.85" && match.PID == 1401 &&
			match.RuntimeStatus == "running_artifact" && match.EvidenceSource == "live_java_home_lib" {
			return
		}
	}
	t.Fatalf("Tomcat library metadata was not linked to the running JVM as a candidate: %+v", matches)
}

func TestRuntimeAssociationRequiresStableProcessIdentityWhenMarkerPresent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.jar")
	writeMetadataJar(t, path, "3.2.1", "2.23.1")
	marker := processStartMarker(os.Getpid())
	if marker == "" {
		t.Fatal("unable to read test process creation marker")
	}
	process := RunningProcess{
		PID: os.Getpid(), StartMarker: marker, Name: "java", WorkDir: filepath.Dir(path),
		Args: []string{"java", "-jar", path},
	}
	current := CollectLiveRunningFrameworks(context.Background(), []RunningProcess{process})
	if len(current) == 0 || !current[0].ProcessIdentityVerified {
		t.Fatalf("stable process marker was not double-checked: %+v", current)
	}
	process.StartMarker = marker + "stale"
	if stale := CollectLiveRunningFrameworks(context.Background(), []RunningProcess{process}); len(stale) != 0 {
		t.Fatalf("stale/reused process identity retained framework candidates: %+v", stale)
	}
}

func TestPIDChangeDuringArchiveReadDropsEvidenceAndDoesNotSuppressNextValidInstance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.jar")
	writeMetadataJar(t, path, "2.7.10", "2.17.1")
	process := RunningProcess{
		PID: 2301, StartMarker: "original-start", Name: "java", WorkDir: filepath.Dir(path),
		Args: []string{"java", "-jar", path},
	}
	calls := 0
	identityMatches := func(_ RunningProcess) bool {
		calls++
		// The first PID is reused while its archive is scanned. A later
		// discovery of the same PID is valid; dedup state must roll back.
		return calls != 2
	}
	matches := collectLiveRunningFrameworks(context.Background(), []RunningProcess{process, process}, identityMatches)
	if calls != 4 {
		t.Fatalf("expected before/after identity checks for each instance, got %d", calls)
	}
	if len(matches) == 0 {
		t.Fatal("valid later process should still produce candidate metadata")
	}
	for _, match := range matches {
		if match.RuntimeStatus != "running_artifact" || !match.ProcessIdentityVerified || match.Version == "" {
			t.Fatalf("unstable process evidence escaped or valid evidence lost: %+v", match)
		}
	}
}
