package collector

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"sentinel-inspect/agent/internal/executor"
)

func init() {
	executor.RegisterInventorySearch(SearchInventory)
}

var frameworkKeywordAliases = map[string][]string{
	"spring-boot":      {"spring-boot", "org.springframework.boot", "spring-boot-starter"},
	"spring-framework": {"spring-core", "spring-webmvc", "spring-beans", "springframework"},
	"struts2":          {"struts2", "struts2-core", "org.apache.struts"},
	"shiro":            {"shiro", "shiro-core", "shiro-web"},
	"fastjson":         {"fastjson", "fastjson2", "com.alibaba"},
	"log4j2":           {"log4j-core", "log4j-api", "log4j"},
	"jackson":          {"jackson-databind", "jackson-core"},
	"django":           {"django"},
	"flask":            {"flask"},
	"fastapi":          {"fastapi"},
	"express":          {"express"},
	"nextjs":           {"next", "nextjs"},
	"nuxtjs":           {"nuxt", "nuxtjs"},
	"vue":              {"vue"},
	"react":            {"react", "react-dom"},
	"thinkphp":         {"thinkphp", "topthink/framework"},
	"laravel":          {"laravel", "laravel/framework"},
	"symfony":          {"symfony", "symfony/http-kernel", "symfony/framework-bundle"},
	"wordpress":        {"wordpress"},
	"aspnetcore":       {"microsoft.aspnetcore", "aspnetcore"},
	"gin":              {"github.com/gin-gonic/gin", "gin-gonic"},
	"undertow":         {"undertow", "undertow-core"},
	"druid":            {"druid", "com.alibaba:druid"},
	"mybatis":          {"mybatis", "mybatis-spring"},
}

func expandFrameworkKeywords(keywords []string) []string {
	out := make([]string, 0, len(keywords)*2)
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, kw := range keywords {
		add(kw)
		if aliases, ok := frameworkKeywordAliases[kw]; ok {
			for _, a := range aliases {
				add(a)
			}
		}
	}
	return out
}

type inventoryScopeResult struct {
	Scope          string `json:"scope"`
	Status         string `json:"status"`
	ComponentCount int    `json:"componentCount"`
}

func collectionStatus(ctx context.Context, err error) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return "timed_out"
	}
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return "cancelled"
	}
	if err != nil {
		return "failed"
	}
	return "completed"
}

func collectInventoryScopes(
	ctx context.Context,
	scopes []string,
	collect func(context.Context, string) ([]Component, error),
) ([]LiveFrameworkMatch, []inventoryScopeResult, bool) {
	matches := make([]LiveFrameworkMatch, 0, 256)
	reports := make([]inventoryScopeResult, 0, len(scopes))
	complete := true
	for _, scope := range scopes {
		status := collectionStatus(ctx, nil)
		var part []Component
		if status == "completed" {
			var err error
			part, err = collect(ctx, scope)
			status = collectionStatus(ctx, err)
		}
		if status != "completed" {
			complete = false
			// A failed or interrupted scope may have returned only a partial snapshot.
			// Never treat that partial output as evidence of absence.
			reports = append(reports, inventoryScopeResult{Scope: scope, Status: status})
			continue
		}
		reports = append(reports, inventoryScopeResult{Scope: scope, Status: status, ComponentCount: len(part)})
		for _, c := range part {
			matches = append(matches, LiveFrameworkMatch{
				Ecosystem:      c.Ecosystem,
				Name:           c.Name,
				Version:        c.Version,
				Architecture:   c.Architecture,
				InstallPath:    c.InstallPath,
				RuntimeStatus:  "disk_static",
				EvidenceSource: "disk_sbom",
			})
		}
	}
	return matches, reports, complete
}

func collectWindowsKB(
	ctx context.Context,
	wantKB bool,
	goos string,
	query func(context.Context) ([]string, error),
) ([]LiveFrameworkMatch, string) {
	if !wantKB {
		return nil, "not_requested"
	}
	if goos != "windows" {
		return nil, "unsupported"
	}
	if status := collectionStatus(ctx, nil); status != "completed" {
		return nil, status
	}
	kbs, err := query(ctx)
	if status := collectionStatus(ctx, err); status != "completed" {
		return nil, status
	}
	matches := make([]LiveFrameworkMatch, 0, len(kbs))
	for _, kb := range kbs {
		matches = append(matches, LiveFrameworkMatch{
			Ecosystem:      "windows_kb",
			Name:           kb,
			Version:        "installed",
			Architecture:   runtime.GOARCH,
			InstallPath:    `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`,
			RuntimeStatus:  "installed_registry",
			EvidenceSource: "windows_cbs_registry",
		})
	}
	return matches, "completed"
}

// SearchInventory is the zero-upgrade universal software/middleware/framework/OA/KB
// search primitive invoked by the software_inventory_search and framework service_version
// read-only probes. It prioritizes zero-downtime live running process introspection first
// and merges full-disk SBOM evidence without ever stopping or restarting any service.
func SearchInventory(ctx context.Context, query string, includeKB bool) ([]byte, error) {
	rawKeywords := strings.FieldsFunc(query, func(r rune) bool {
		return r == ',' || r == ';' || r == '|' || r == '，' || r == '；'
	})
	keywords := make([]string, 0, 8)
	seenKw := map[string]bool{}
	wantKB := includeKB
	for _, kw := range rawKeywords {
		cleaned := strings.ToLower(sanitizeField(kw, 80))
		if cleaned == "" || seenKw[cleaned] {
			continue
		}
		seenKw[cleaned] = true
		keywords = append(keywords, cleaned)
		if strings.HasPrefix(cleaned, "kb") && len(cleaned) >= 6 {
			wantKB = true
		}
		if len(keywords) >= 8 {
			break
		}
	}
	matchTerms := expandFrameworkKeywords(keywords)

	// Phase 1 (Priority): Live zero-downtime introspection of currently running processes
	// (read-only /proc/<pid>/maps, /proc/<pid>/fd, safe runtime env homes, IIS applicationHost.config,
	// Python site/dist-packages, Node node_modules/lockfiles, PHP installed.json/source constants, Go buildinfo).
	procs := discoverRunningProcesses(ctx)
	candidates := CollectLiveRunningFrameworks(ctx, procs)
	liveProcessStatus := collectionStatus(ctx, nil)

	// Phase 2: Full-disk & package-manager SBOM sweep (catches stopped/standby/static deployments).
	scopesToScan := []string{"middleware_runtime", "os_config", "os_pkg", "java_jar", "python_pip", "node_npm", "web_frameworks"}
	scopeMatches, scopeResults, scopesComplete := collectInventoryScopes(ctx, scopesToScan, func(ctx context.Context, scope string) ([]Component, error) {
		return Collect(ctx, []string{scope})
	})
	candidates = append(candidates, scopeMatches...)

	// Include Windows Update KB hotfixes when requested or when a KBxxxxxxx keyword is queried.
	kbMatches, kbStatus := collectWindowsKB(ctx, wantKB, runtime.GOOS, func(ctx context.Context) ([]string, error) {
		return executor.QueryWindowsHotfixes(ctx, 15000)
	})
	candidates = append(candidates, kbMatches...)

	// Also match against running process names/paths/args for arbitrary novel OA/app names
	// (including Java -jar Fat JAR executable names).
	for _, p := range procs {
		if p.StartMarker != "" && !processIdentityMatches(p) {
			continue
		}
		joined := strings.ToLower(p.Name + " " + p.ExePath + " " + strings.Join(p.Args, " "))
		for _, kw := range matchTerms {
			if strings.Contains(joined, kw) {
				ver := ""
				installPath := p.ExePath
				for i := 0; i < len(p.Args)-1; i++ {
					if p.Args[i] == "-jar" && strings.TrimSpace(p.Args[i+1]) != "" {
						installPath = p.Args[i+1]
						break
					}
				}
				if p.ExePath != "" {
					if mainVer, _ := goBuildInfoVersion(p.ExePath); mainVer != "" {
						ver = mainVer
					}
				}
				if ver == "" {
					ver = "running"
				}
				if p.StartMarker != "" && !processIdentityMatches(p) {
					break
				}
				candidates = append(candidates, LiveFrameworkMatch{
					Ecosystem:               "running_process",
					Name:                    sanitizeField(p.Name, 256),
					Version:                 ver,
					Architecture:            runtime.GOARCH,
					InstallPath:             sanitizeField(installPath, 1024),
					RuntimeStatus:           "running_artifact",
					PID:                     p.PID,
					ProcessName:             sanitizeField(p.Name, 128),
					EvidenceSource:          "live_process_table",
					ProcessIdentityVerified: p.StartMarker != "",
				})
				break
			}
		}
	}

	// Deduplicate preferring process-associated evidence over disk-only evidence
	// for identical artifacts. Neither proves a Java class is currently loaded.
	byKey := map[string]LiveFrameworkMatch{}
	processAssociatedBases := map[string]bool{}
	order := make([]string, 0, 64)
	for _, comp := range candidates {
		haystack := strings.ToLower(comp.Name + " " + comp.InstallPath + " " + comp.Ecosystem)
		matched := false
		for _, kw := range matchTerms {
			if strings.Contains(haystack, kw) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		baseKey := comp.Ecosystem + "\x00" + strings.ToLower(comp.Name) + "\x00" + comp.Version + "\x00" + comp.InstallPath
		if comp.RuntimeStatus == "disk_static" && processAssociatedBases[baseKey] {
			continue
		}
		key := baseKey
		if comp.RuntimeStatus == "running_artifact" {
			processAssociatedBases[baseKey] = true
			key += "\x00pid=" + strconv.Itoa(comp.PID)
		}
		if existing, exists := byKey[key]; exists {
			if existing.RuntimeStatus != "running_artifact" && comp.RuntimeStatus == "running_artifact" {
				byKey[key] = comp
			}
			continue
		}
		byKey[key] = comp
		order = append(order, key)
	}

	matches := make([]LiveFrameworkMatch, 0, len(order))
	for _, k := range order {
		matches = append(matches, byKey[k])
	}
	// Rank process-associated artifacts with concrete versions first.
	sort.SliceStable(matches, func(i, j int) bool {
		li := matches[i].RuntimeStatus == "running_artifact"
		lj := matches[j].RuntimeStatus == "running_artifact"
		if li != lj {
			return li
		}
		vi := matches[i].Version != "running" && matches[i].Version != "shaded-detected" && matches[i].Version != "present"
		vj := matches[j].Version != "running" && matches[j].Version != "shaded-detected" && matches[j].Version != "present"
		return vi && !vj
	})
	matchesTruncated := len(matches) > 200
	if matchesTruncated {
		matches = matches[:200]
	}
	liveRunningCount := 0
	for _, m := range matches {
		if m.RuntimeStatus == "running_artifact" {
			liveRunningCount++
		}
	}

	collectionComplete := liveProcessStatus == "completed" && scopesComplete &&
		(kbStatus == "completed" || kbStatus == "not_requested") && !matchesTruncated && ctx.Err() == nil
	return json.Marshal(map[string]any{
		"probe":          "software_inventory_search",
		"zeroDowntime":   true,
		"inspectionMode": "live_readonly_process_introspection",
		// Process arguments and current archive files do not prove the exact
		// class bytes already loaded in a running JVM. Never advertise full
		// framework runtime coverage merely because a disk sweep finished.
		"runtimeFrameworkCoverage": "partial",
		"collectionComplete":       collectionComplete,
		"liveProcessStatus":        liveProcessStatus,
		"scopeResults":             scopeResults,
		"windowsKbStatus":          kbStatus,
		"matchesTruncated":         matchesTruncated,
		"keywords":                 keywords,
		"totalScanned":             len(candidates),
		"liveRunningCount":         liveRunningCount,
		"matchedCount":             len(matches),
		"windowsKbsChecked":        kbStatus == "completed",
		"matches":                  matches,
	})
}
