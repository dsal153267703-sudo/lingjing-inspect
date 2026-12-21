package collector

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"

	"sentinel-inspect/agent/internal/executor"
)

func init() {
	executor.RegisterInventorySearch(SearchInventory)
}

// SearchInventory is the zero-upgrade universal software/middleware/framework/OA/KB
// search primitive invoked by the software_inventory_search read-only probe.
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

	scopesToScan := []string{"middleware_runtime", "os_config", "os_pkg", "java_jar", "python_pip", "node_npm", "web_frameworks"}
	allComps := make([]Component, 0, 256)
	for _, scope := range scopesToScan {
		if ctx.Err() != nil {
			break
		}
		if part, err := Collect(ctx, []string{scope}); err == nil {
			allComps = append(allComps, part...)
		}
	}

	// Include Windows Update KB hotfixes when requested or when a KBxxxxxxx keyword is queried.
	kbChecked := false
	if wantKB && runtime.GOOS == "windows" {
		if kbs, err := executor.QueryWindowsHotfixes(ctx, 15000); err == nil {
			kbChecked = true
			for _, kb := range kbs {
				allComps = append(allComps, Component{
					Ecosystem:    "windows_kb",
					Name:         kb,
					Version:      "installed",
					Architecture: runtime.GOARCH,
					InstallPath:  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`,
				})
			}
		}
	}

	// Also match against running process names/paths/args for arbitrary novel OA/app names
	// (including Java -jar Fat JAR executable names).
	procs := discoverRunningProcesses(ctx)
	for _, p := range procs {
		joined := strings.ToLower(p.Name + " " + p.ExePath + " " + strings.Join(p.Args, " "))
		for _, kw := range keywords {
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
				allComps = append(allComps, Component{
					Ecosystem:    "running_process",
					Name:         sanitizeField(p.Name, 256),
					Version:      ver,
					Architecture: runtime.GOARCH,
					InstallPath:  sanitizeField(installPath, 1024),
				})
				break
			}
		}
	}

	matches := make([]Component, 0, 32)
	seen := map[string]bool{}
	for _, comp := range allComps {
		haystack := strings.ToLower(comp.Name + " " + comp.InstallPath + " " + comp.Ecosystem)
		matched := false
		for _, kw := range keywords {
			if strings.Contains(haystack, kw) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		key := comp.Ecosystem + "\x00" + strings.ToLower(comp.Name) + "\x00" + comp.Version + "\x00" + comp.InstallPath
		if seen[key] {
			continue
		}
		seen[key] = true
		matches = append(matches, comp)
		if len(matches) >= 200 {
			break
		}
	}

	return json.Marshal(map[string]any{
		"probe":             "software_inventory_search",
		"keywords":          keywords,
		"totalScanned":      len(allComps),
		"matchedCount":      len(matches),
		"windowsKbsChecked": kbChecked,
		"matches":           matches,
	})
}
