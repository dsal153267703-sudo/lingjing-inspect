package collector

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"sentinel-inspect/agent/internal/diskscan"
)

var (
	reJarFilenameVer = regexp.MustCompile(`^([A-Za-z0-9_.-]+?)-([0-9]+\.[0-9]+(?:\.[0-9]+){0,2}(?:[._-][A-Za-z0-9]+)*)\.jar$`)
	reReqPinned      = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*==\s*([0-9A-Za-z.+!_-]+)`)
	reWPVersion      = regexp.MustCompile(`\$wp_version\s*=\s*['"]([0-9]+\.[0-9]+(?:\.[0-9]+)?)['"]`)
	reGemSpecLine    = regexp.MustCompile(`^\s{4}([A-Za-z0-9_.-]+)\s+\(([0-9A-Za-z.+_-]+)\)\s*$`)
	reClasspathIdx   = regexp.MustCompile(`"([^"]+\.jar)"`)
)

// shadedClassFingerprints identifies high-risk Java components inside flattened
// or stripped Uber/Shaded JARs where META-INF/maven/*/*/pom.properties was dropped.
var shadedClassFingerprints = []struct {
	needle    string
	name      string
	ecosystem string
	version   string
}{
	{needle: "org/apache/logging/log4j/core/lookup/jndilookup.class", name: "log4j-jndi-lookup", ecosystem: "maven", version: "present"},
	{needle: "org/apache/logging/log4j/core/logger.class", name: "log4j-core", ecosystem: "maven", version: "shaded-detected"},
	{needle: "com/alibaba/fastjson/json.class", name: "fastjson", ecosystem: "maven", version: "shaded-detected"},
	{needle: "com/alibaba/fastjson2/json.class", name: "fastjson2", ecosystem: "maven", version: "shaded-detected"},
	{needle: "org/apache/struts2/dispatcher/", name: "struts2-core", ecosystem: "maven", version: "shaded-detected"},
	{needle: "org/apache/shiro/web/mgt/", name: "shiro-web", ecosystem: "maven", version: "shaded-detected"},
	{needle: "org/springframework/web/servlet/dispatcherservlet.class", name: "spring-webmvc", ecosystem: "maven", version: "shaded-detected"},
	{needle: "org/springframework/cloud/gateway/", name: "spring-cloud-gateway", ecosystem: "maven", version: "shaded-detected"},
	{needle: "com/fasterxml/jackson/databind/objectmapper.class", name: "jackson-databind", ecosystem: "maven", version: "shaded-detected"},
	{needle: "org/apache/commons/text/stringsubstitutor.class", name: "commons-text", ecosystem: "maven", version: "shaded-detected"},
	{needle: "org/apache/commons/collections/functors/invokertransformer.class", name: "commons-collections", ecosystem: "maven", version: "shaded-detected"},
	{needle: "com/thoughtworks/xstream/xstream.class", name: "xstream", ecosystem: "maven", version: "shaded-detected"},
	{needle: "org/eclipse/jetty/server/server.class", name: "jetty-server", ecosystem: "middleware", version: "shaded-detected"},
	{needle: "io/undertow/undertow.class", name: "undertow-core", ecosystem: "middleware", version: "shaded-detected"},
}

// ParsePomProperties extracts Maven artifactId and version from META-INF/maven/*/*/pom.properties.
func ParsePomProperties(r io.Reader) (Component, bool) {
	if r == nil {
		return Component{}, false
	}
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	var groupID, artifactID, version string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "groupId":
			groupID = sanitizeField(v, 256)
		case "artifactId":
			artifactID = sanitizeField(v, 256)
		case "version":
			version = sanitizeField(v, 128)
		}
	}
	if artifactID == "" || version == "" {
		return Component{}, false
	}
	comp := Component{Ecosystem: "maven", Name: artifactID, Version: version}
	if groupID != "" {
		comp.InstallPath = groupID + ":" + artifactID
	}
	return comp, true
}

func isNestedJarEntry(lower string, isEar bool) bool {
	if !strings.HasSuffix(lower, ".jar") && !(isEar && strings.HasSuffix(lower, ".war")) {
		return false
	}
	if strings.HasPrefix(lower, "boot-inf/lib/") ||
		strings.HasPrefix(lower, "web-inf/lib/") ||
		strings.HasPrefix(lower, "web-inf/lib-provided/") ||
		strings.HasPrefix(lower, "app-inf/lib/") ||
		strings.HasPrefix(lower, "lib/") {
		return true
	}
	// Enterprise Archive (.ear) bundles root-level WARs and shared JARs.
	return isEar && !strings.Contains(lower, "/")
}

func parseClasspathIndex(r io.Reader, installPath string) []Component {
	sc := bufio.NewScanner(io.LimitReader(r, 512<<10))
	var out []Component
	for sc.Scan() {
		m := reClasspathIdx.FindStringSubmatch(sc.Text())
		if len(m) != 2 {
			continue
		}
		entryPath := strings.TrimSpace(m[1])
		base := filepath.Base(entryPath)
		if fm := reJarFilenameVer.FindStringSubmatch(base); len(fm) == 3 {
			out = append(out, Component{
				Ecosystem:   "maven",
				Name:        fm[1],
				Version:     fm[2],
				InstallPath: installPath + "!" + entryPath,
			})
		}
	}
	return out
}

func parseManifestSpringAndBundle(r io.Reader) []Component {
	data, err := io.ReadAll(io.LimitReader(r, 128<<10))
	if err != nil {
		return nil
	}
	var out []Component
	if comps, err := ParseJARManifest(bytes.NewReader(data)); err == nil {
		out = append(out, comps...)
	}
	// Also parse Spring-Boot-Version and OSGi Bundle-SymbolicName / Bundle-Version.
	sc := bufio.NewScanner(bytes.NewReader(data))
	var sbVer, bundleName, bundleVer string
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = sanitizeField(v, 256)
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "spring-boot-version":
			sbVer = v
		case "bundle-symbolicname":
			if cut, _, found := strings.Cut(v, ";"); found {
				v = strings.TrimSpace(cut)
			}
			bundleName = v
		case "bundle-version":
			bundleVer = v
		}
	}
	if sbVer != "" {
		out = append(out, Component{Ecosystem: "maven", Name: "spring-boot", Version: sbVer})
	}
	if len(out) == 0 && bundleName != "" && bundleVer != "" {
		out = append(out, Component{Ecosystem: "maven", Name: bundleName, Version: bundleVer})
	}
	return out
}

func extractJarArchiveMetadata(zr *zip.Reader, ra io.ReaderAt, installPath string, allowNested bool) []Component {
	const (
		maxEntries            = 150000
		maxNestedJars         = 1500
		maxStoredNestedBytes  = 128 << 20
		maxDeflateSingleBytes = 16 << 20
		maxDeflateTotalBytes  = 32 << 20
	)
	if len(zr.File) > maxEntries {
		return nil
	}
	isEar := strings.HasSuffix(strings.ToLower(installPath), ".ear")
	var out []Component
	seen := map[string]bool{}
	versionedNames := map[string]bool{}
	add := func(c Component) {
		c.Name = sanitizeField(c.Name, 512)
		c.Version = sanitizeField(c.Version, 256)
		if c.InstallPath == "" {
			c.InstallPath = sanitizeField(installPath, 1024)
		} else {
			c.InstallPath = sanitizeField(c.InstallPath, 1024)
		}
		if c.Name == "" || c.Version == "" {
			return
		}
		lowerName := strings.ToLower(c.Name)
		k := lowerName + "\x00" + c.Version + "\x00" + c.InstallPath
		if seen[k] {
			return
		}
		seen[k] = true
		if c.Version != "shaded-detected" && c.Version != "present" {
			versionedNames[lowerName] = true
		}
		out = append(out, c)
	}

	nestedCount := 0
	var deflatedReadBytes int64
	foundPom := false
	var classpathIdxEntries []Component
	shadedMatches := map[int]string{}

	for _, entry := range zr.File {
		name := entry.Name
		lower := strings.ToLower(name)
		// 1. Tomcat ServerInfo.properties inside catalina.jar / tomcat-embed-core.jar
		if name == "org/apache/catalina/util/ServerInfo.properties" && entry.UncompressedSize64 <= 64<<10 {
			if rc, err := entry.Open(); err == nil {
				raw, _ := io.ReadAll(io.LimitReader(rc, 64<<10))
				_ = rc.Close()
				sc := bufio.NewScanner(bytes.NewReader(raw))
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if strings.HasPrefix(line, "server.number=") {
						add(Component{
							Ecosystem:   "middleware",
							Name:        "apache-tomcat",
							Version:     strings.TrimPrefix(line, "server.number="),
							InstallPath: installPath,
						})
					}
				}
			}
			continue
		}
		// 2. Maven pom.properties (authoritative artifactId + version; handles multi-POM Shaded/Uber JARs)
		if strings.HasPrefix(lower, "meta-inf/maven/") && strings.HasSuffix(lower, "/pom.properties") && entry.UncompressedSize64 <= 64<<10 {
			if rc, err := entry.Open(); err == nil {
				if comp, ok := ParsePomProperties(rc); ok {
					foundPom = true
					// Preserve outer archive path plus inner maven coordinate for auditability & groupId search.
					if comp.InstallPath != "" {
						comp.InstallPath = installPath + "!" + name + " (" + comp.InstallPath + ")"
					} else {
						comp.InstallPath = installPath + "!" + name
					}
					add(comp)
				}
				_ = rc.Close()
			}
			continue
		}
		// 3. MANIFEST.MF (including Spring-Boot-Version & OSGi Bundle-SymbolicName)
		if lower == "meta-inf/manifest.mf" && entry.UncompressedSize64 <= 1<<20 {
			if rc, err := entry.Open(); err == nil {
				for _, comp := range parseManifestSpringAndBundle(rc) {
					add(comp)
				}
				_ = rc.Close()
			}
			continue
		}
		// 4. Spring Boot BOOT-INF/classpath.idx (complete dependency list fallback)
		if allowNested && lower == "boot-inf/classpath.idx" && entry.UncompressedSize64 <= 512<<10 {
			if rc, err := entry.Open(); err == nil {
				classpathIdxEntries = append(classpathIdxEntries, parseClasspathIndex(rc, installPath)...)
				_ = rc.Close()
			}
			continue
		}
		// 5. Depth-1 nested JARs inside Spring Boot Fat JARs, WARs, OneJARs, Quarkus & EARs
		if allowNested && nestedCount < maxNestedJars && isNestedJarEntry(lower, isEar) {
			nestedCount++
			nestedPath := installPath + "!" + name
			base := filepath.Base(name)
			extractedInner := false

			if ra != nil && entry.Method == zip.Store && entry.UncompressedSize64 > 0 && entry.UncompressedSize64 <= maxStoredNestedBytes {
				// Zero-copy SectionReader path for uncompressed Spring Boot BOOT-INF/lib/*.jar!
				// Reads only the nested central directory + pom.properties/MANIFEST.MF with ~0 RAM.
				if offset, offErr := entry.DataOffset(); offErr == nil {
					sr := io.NewSectionReader(ra, offset, int64(entry.UncompressedSize64))
					if innerZip, zErr := zip.NewReader(sr, int64(entry.UncompressedSize64)); zErr == nil {
						innerComps := extractJarArchiveMetadata(innerZip, sr, nestedPath, isEar && strings.HasSuffix(lower, ".war"))
						if len(innerComps) > 0 {
							extractedInner = true
							for _, ic := range innerComps {
								add(ic)
							}
						}
					}
				}
			} else if entry.UncompressedSize64 > 0 && entry.UncompressedSize64 <= maxDeflateSingleBytes &&
				deflatedReadBytes+int64(entry.UncompressedSize64) <= maxDeflateTotalBytes {
				// Bounded in-memory inflate path for compressed nested JARs (e.g., WAR WEB-INF/lib).
				if rc, err := entry.Open(); err == nil {
					buf, readErr := io.ReadAll(io.LimitReader(rc, maxDeflateSingleBytes+1))
					_ = rc.Close()
					if readErr == nil && int64(len(buf)) <= maxDeflateSingleBytes {
						deflatedReadBytes += int64(len(buf))
						br := bytes.NewReader(buf)
						if innerZip, zErr := zip.NewReader(br, int64(len(buf))); zErr == nil {
							innerComps := extractJarArchiveMetadata(innerZip, br, nestedPath, false)
							if len(innerComps) > 0 {
								extractedInner = true
								for _, ic := range innerComps {
									add(ic)
								}
							}
						}
					}
				}
			}
			// Always fall back to Maven filename parsing so NO nested JAR is silently dropped!
			if !extractedInner {
				if m := reJarFilenameVer.FindStringSubmatch(base); len(m) == 3 {
					add(Component{
						Ecosystem:   "maven",
						Name:        m[1],
						Version:     m[2],
						InstallPath: nestedPath,
					})
				}
			}
			continue
		}
		// 6. Central-directory class fingerprints for flattened/stripped Shaded Uber JARs (zero extra I/O)
		if strings.HasSuffix(lower, ".class") {
			for idx, fp := range shadedClassFingerprints {
				if _, already := shadedMatches[idx]; already {
					continue
				}
				if strings.Contains(lower, fp.needle) {
					shadedMatches[idx] = name
				}
			}
		}
	}

	// Merge BOOT-INF/classpath.idx entries for any JAR not already resolved by versioned metadata.
	for _, idxComp := range classpathIdxEntries {
		if !versionedNames[strings.ToLower(idxComp.Name)] {
			add(idxComp)
		}
	}

	// Emit shaded/stripped class markers ONLY when not superseded by an exact versioned artifact
	// (except log4j-jndi-lookup, which is always a high-value JNDI-presence indicator).
	for idx, classPath := range shadedMatches {
		fp := shadedClassFingerprints[idx]
		if fp.name != "log4j-jndi-lookup" && versionedNames[strings.ToLower(fp.name)] {
			continue
		}
		add(Component{
			Ecosystem:   fp.ecosystem,
			Name:        fp.name,
			Version:     fp.version,
			InstallPath: installPath + "!" + classPath,
		})
	}

	if !foundPom && len(out) == 0 {
		if m := reJarFilenameVer.FindStringSubmatch(filepath.Base(installPath)); len(m) == 3 {
			add(Component{Ecosystem: "maven", Name: m[1], Version: m[2], InstallPath: installPath})
		}
	}
	return out
}

// ParseJARDeep reads a regular .jar, .war, or .ear file safely, extracting MANIFEST.MF,
// pom.properties, Tomcat ServerInfo, Spring Boot classpath.idx, zero-copy nested
// BOOT-INF/WEB-INF/APP-INF/lib archives, and shaded/stripped class fingerprints.
func ParseJARDeep(path string) ([]Component, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 512<<20 {
		return nil, errors.New("JAR/WAR/EAR archive is not a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, err
	}
	return extractJarArchiveMetadata(zr, f, path, true), nil
}

func priorityDirsFromProcs(procs []RunningProcess) []string {
	var dirs []string
	seen := map[string]bool{}
	add := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		c := filepath.Clean(d)
		if seen[c] || c == "/" || (len(c) <= 3 && strings.HasSuffix(c, `:\`)) {
			return
		}
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			seen[c] = true
			dirs = append(dirs, c)
		}
	}
	for _, p := range procs {
		if p.WorkDir != "" {
			add(p.WorkDir)
		}
		if p.ExePath != "" {
			add(filepath.Dir(p.ExePath))
		}
		for i := 0; i < len(p.Args); i++ {
			arg := p.Args[i]
			if arg == "-jar" && i+1 < len(p.Args) && filepath.IsAbs(p.Args[i+1]) {
				add(filepath.Dir(p.Args[i+1]))
			}
			for _, prop := range []string{"-Dcatalina.home=", "-Dcatalina.base=", "-Dnacos.home=", "-Djetty.home=", "-Dweblogic.home=", "-Dtongweb.home="} {
				if strings.HasPrefix(arg, prop) {
					add(strings.TrimPrefix(arg, prop))
				}
			}
		}
	}
	return dirs
}

// collectJavaEnhanced discovers JARs/WARs/EARs in running Java processes AND across
// all local disks/mounted filesystems via the single-pass EDR full-disk host index.
func collectJavaEnhanced(ctx context.Context) ([]Component, error) {
	procs := discoverRunningProcesses(ctx)
	var directArchives []string
	var priorityRoots []string
	seenRoot := map[string]bool{}
	addRoot := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		cleaned := filepath.Clean(dir)
		if seenRoot[cleaned] {
			return
		}
		if st, err := os.Stat(cleaned); err == nil && st.IsDir() {
			seenRoot[cleaned] = true
			priorityRoots = append(priorityRoots, cleaned)
		}
	}

	// 1. Running Java processes: capture mapped JARs (/proc/<pid>/maps & fd), safe runtime env homes, and -jar/-cp/-Dloader.path/-Dcatalina.home/WorkDir paths.
	for _, p := range procs {
		if !strings.Contains(strings.ToLower(p.Name), "java") {
			continue
		}
		for _, mapped := range p.MappedFiles {
			lm := strings.ToLower(mapped)
			if strings.HasSuffix(lm, ".jar") || strings.HasSuffix(lm, ".war") || strings.HasSuffix(lm, ".ear") {
				directArchives = append(directArchives, mapped)
			}
		}
		for _, envKey := range []string{"CATALINA_HOME", "CATALINA_BASE", "NACOS_HOME", "JETTY_HOME", "TONGWEB_HOME", "WL_HOME"} {
			if home := p.Env[envKey]; home != "" {
				addRoot(filepath.Join(home, "lib"))
				addRoot(filepath.Join(home, "webapps"))
				addRoot(filepath.Join(home, "target"))
			}
		}
		for i := 0; i < len(p.Args); i++ {
			arg := p.Args[i]
			if arg == "-jar" && i+1 < len(p.Args) {
				jarPath := p.Args[i+1]
				if !filepath.IsAbs(jarPath) && p.WorkDir != "" {
					jarPath = filepath.Join(p.WorkDir, jarPath)
				}
				directArchives = append(directArchives, jarPath)
				if filepath.IsAbs(jarPath) {
					addRoot(filepath.Dir(jarPath))
				}
			}
			if (arg == "-cp" || arg == "-classpath") && i+1 < len(p.Args) {
				for _, entry := range filepath.SplitList(p.Args[i+1]) {
					entry = strings.TrimSuffix(entry, "*")
					low := strings.ToLower(entry)
					if strings.HasSuffix(low, ".jar") || strings.HasSuffix(low, ".war") || strings.HasSuffix(low, ".ear") {
						directArchives = append(directArchives, entry)
					} else if entry != "" {
						addRoot(entry)
					}
				}
			}
			if strings.HasPrefix(arg, "-Dloader.path=") {
				for _, part := range strings.Split(strings.TrimPrefix(arg, "-Dloader.path="), ",") {
					part = strings.TrimSpace(part)
					if part == "" {
						continue
					}
					if !filepath.IsAbs(part) && p.WorkDir != "" {
						part = filepath.Join(p.WorkDir, part)
					}
					low := strings.ToLower(part)
					if strings.HasSuffix(low, ".jar") || strings.HasSuffix(low, ".war") || strings.HasSuffix(low, ".ear") {
						directArchives = append(directArchives, part)
					} else {
						addRoot(part)
					}
				}
			}
			for _, prop := range []string{"-Dcatalina.home=", "-Dcatalina.base=", "-Dnacos.home=", "-Djetty.home=", "-Dweblogic.home="} {
				if strings.HasPrefix(arg, prop) {
					home := strings.TrimPrefix(arg, prop)
					addRoot(filepath.Join(home, "lib"))
					addRoot(filepath.Join(home, "webapps"))
					addRoot(filepath.Join(home, "target"))
				}
			}
		}
		if p.WorkDir != "" {
			addRoot(p.WorkDir)
		}
	}

	var result []Component
	seenArchive := map[string]bool{}
	inspectOne := func(path string) {
		cleaned := filepath.Clean(path)
		if seenArchive[cleaned] {
			return
		}
		seenArchive[cleaned] = true
		if pieces, err := ParseJARDeep(cleaned); err == nil {
			result = append(result, pieces...)
		}
	}

	for _, a := range directArchives {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		inspectOne(a)
	}

	// 2. EDR full-disk silent host index: finds ALL .jar/.war/.ear across EVERY local drive & mountpoint.
	idx := diskscan.BuildHostIndex(ctx, append(priorityRoots, priorityDirsFromProcs(procs)...), 0)
	for _, jarPath := range idx.JarArchives {
		if ctx.Err() != nil {
			break
		}
		inspectOne(jarPath)
	}
	return result, nil
}

// ParsePythonDistInfo reads RFC-822 Name and Version headers from *.dist-info/METADATA or *.egg-info/PKG-INFO.
func ParsePythonDistInfo(r io.Reader, installPath string) (Component, bool) {
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	var name, version string
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if line == "" {
			break // End of headers
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "name":
			name = sanitizeField(v, 256)
		case "version":
			version = sanitizeField(v, 128)
		}
		if name != "" && version != "" {
			break
		}
	}
	if name == "" || version == "" {
		return Component{}, false
	}
	return Component{Ecosystem: "pypi", Name: strings.ToLower(name), Version: version, InstallPath: sanitizeField(installPath, 1024)}, true
}

// ParseRequirementsTxt parses pinned Python dependencies (pkg==1.2.3) from requirements.txt.
func ParseRequirementsTxt(r io.Reader, installPath string) []Component {
	sc := bufio.NewScanner(io.LimitReader(r, 256<<10))
	var out []Component
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		if m := reReqPinned.FindStringSubmatch(line); len(m) == 3 {
			out = append(out, Component{
				Ecosystem:   "pypi",
				Name:        strings.ToLower(sanitizeField(m[1], 256)),
				Version:     sanitizeField(m[2], 128),
				InstallPath: sanitizeField(installPath, 1024),
			})
		}
	}
	return out
}

func scanSitePackages(dir string, maxEntries int) []Component {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Component
	for i, ent := range entries {
		if i >= maxEntries {
			break
		}
		name := ent.Name()
		lower := strings.ToLower(name)
		var metaPath string
		if ent.IsDir() && strings.HasSuffix(lower, ".dist-info") {
			metaPath = filepath.Join(dir, name, "METADATA")
		} else if ent.IsDir() && strings.HasSuffix(lower, ".egg-info") {
			metaPath = filepath.Join(dir, name, "PKG-INFO")
		} else if !ent.IsDir() && strings.HasSuffix(lower, ".egg-info") {
			metaPath = filepath.Join(dir, name)
		} else {
			continue
		}
		if data, err := readSmallRegularFile(metaPath, 128<<10); err == nil {
			if comp, ok := ParsePythonDistInfo(bytes.NewReader(data), metaPath); ok {
				out = append(out, comp)
			}
		}
	}
	return out
}

func collectPythonEnhanced(ctx context.Context) ([]Component, error) {
	var out []Component
	seen := map[string]bool{}
	add := func(c Component) {
		c.Name = sanitizeField(c.Name, 512)
		c.Version = sanitizeField(c.Version, 256)
		c.InstallPath = sanitizeField(c.InstallPath, 1024)
		if c.Name == "" || c.Version == "" {
			return
		}
		k := strings.ToLower(c.Name) + "\x00" + c.Version + "\x00" + c.InstallPath
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, c)
	}

	// 1. Global pip (Linux & Windows via verified python executable).
	pyBins := []string{"/usr/bin/python3", "/usr/local/bin/python3"}
	if runtime.GOOS == "windows" {
		pyBins = nil
		for _, candidate := range []string{"python.exe", "python3.exe"} {
			if found, err := exec.LookPath(candidate); err == nil {
				pyBins = append(pyBins, found)
			}
		}
	}
	for _, py := range pyBins {
		raw := runBoundedVersionCmd(ctx, py, "-m", "pip", "list", "--format=json")
		var rows []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal([]byte(raw), &rows) == nil && len(rows) <= 50000 {
			for _, r := range rows {
				add(Component{Ecosystem: "pypi", Name: strings.ToLower(r.Name), Version: r.Version, InstallPath: py})
			}
			if len(rows) > 0 {
				break
			}
		}
	}

	// 2. Running Python processes: inspect their virtualenv site-packages & project requirements.txt!
	procs := discoverRunningProcesses(ctx)
	seenSite := map[string]bool{}
	for _, p := range procs {
		if ctx.Err() != nil {
			break
		}
		lower := strings.ToLower(p.Name)
		if !strings.Contains(lower, "python") && !strings.Contains(lower, "uvicorn") &&
			!strings.Contains(lower, "gunicorn") && !strings.Contains(lower, "celery") {
			continue
		}
		for _, sp := range pythonSiteDirsForProcess(p) {
			if seenSite[sp] {
				continue
			}
			seenSite[sp] = true
			for _, c := range scanSitePackages(sp, 2000) {
				add(c)
			}
		}
		pyDirs := InferAppWorkDirs(p.Name, p.Args)
		if p.WorkDir != "" {
			pyDirs = append([]string{p.WorkDir}, pyDirs...)
		}
		for _, dir := range pyDirs {
			reqPath := filepath.Join(dir, "requirements.txt")
			if data, err := readSmallRegularFile(reqPath, 256<<10); err == nil {
				for _, c := range ParseRequirementsTxt(bytes.NewReader(data), reqPath) {
					add(c)
				}
			}
			for _, c := range ParsePythonPyprojectAndPoetryLock(dir) {
				add(c)
			}
		}
	}
	// 3. Full-disk silent discovery of ALL Python site-packages & requirements.txt across all drives/mounts.
	idx := diskscan.BuildHostIndex(ctx, priorityDirsFromProcs(procs), 0)
	for _, sp := range idx.SitePackagesDirs {
		if ctx.Err() != nil {
			break
		}
		if seenSite[sp] {
			continue
		}
		seenSite[sp] = true
		for _, c := range scanSitePackages(sp, 2000) {
			add(c)
		}
	}
	for _, reqPath := range idx.RequirementsFiles {
		if ctx.Err() != nil {
			break
		}
		if data, err := readSmallRegularFile(reqPath, 256<<10); err == nil {
			for _, c := range ParseRequirementsTxt(bytes.NewReader(data), reqPath) {
				add(c)
			}
		}
	}
	return out, nil
}

// ParsePackageLockJSON parses npm package-lock.json (v1/v2/v3) into exact installed npm packages.
func ParsePackageLockJSON(r io.Reader, installPath string) ([]Component, error) {
	data, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Component
	seen := map[string]bool{}
	add := func(name, version string) {
		name = sanitizeField(name, 256)
		version = sanitizeField(version, 128)
		if name == "" || version == "" {
			return
		}
		k := name + "\x00" + version
		if seen[k] || len(out) >= 10000 {
			return
		}
		seen[k] = true
		out = append(out, Component{Ecosystem: "npm", Name: name, Version: version, InstallPath: sanitizeField(installPath, 1024)})
	}
	for pkgPath, info := range doc.Packages {
		if pkgPath == "" || info.Version == "" {
			continue
		}
		name := info.Name
		if name == "" {
			if idx := strings.LastIndex(pkgPath, "node_modules/"); idx >= 0 {
				name = pkgPath[idx+len("node_modules/"):]
			}
		}
		add(name, info.Version)
	}
	for name, info := range doc.Dependencies {
		add(name, info.Version)
	}
	return out, nil
}

func scanNodeModulesDir(nmDir string) []Component {
	entries, err := os.ReadDir(nmDir)
	if err != nil {
		return nil
	}
	var out []Component
	for i, ent := range entries {
		if i >= 500 || !ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		if strings.HasPrefix(ent.Name(), "@") {
			scopeDir := filepath.Join(nmDir, ent.Name())
			subEntries, subErr := os.ReadDir(scopeDir)
			if subErr != nil {
				continue
			}
			for j, sub := range subEntries {
				if j >= 200 || !sub.IsDir() {
					continue
				}
				pkgFile := filepath.Join(scopeDir, sub.Name(), "package.json")
				if data, rErr := readSmallRegularFile(pkgFile, 256<<10); rErr == nil {
					if comps, pErr := ParseNPMPackage(bytes.NewReader(data)); pErr == nil {
						for _, c := range comps {
							c.InstallPath = sanitizeField(pkgFile, 1024)
							out = append(out, c)
						}
					}
				}
			}
			continue
		}
		pkgFile := filepath.Join(nmDir, ent.Name(), "package.json")
		if data, rErr := readSmallRegularFile(pkgFile, 256<<10); rErr == nil {
			if comps, pErr := ParseNPMPackage(bytes.NewReader(data)); pErr == nil {
				for _, c := range comps {
					c.InstallPath = sanitizeField(pkgFile, 1024)
					out = append(out, c)
				}
			}
		}
	}
	return out
}

func collectNodeEnhanced(ctx context.Context) ([]Component, error) {
	var out []Component
	seen := map[string]bool{}
	add := func(c Component) {
		c.Name = sanitizeField(c.Name, 512)
		c.Version = sanitizeField(c.Version, 256)
		c.InstallPath = sanitizeField(c.InstallPath, 1024)
		if c.Name == "" || c.Version == "" {
			return
		}
		k := c.Name + "\x00" + c.Version + "\x00" + c.InstallPath
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, c)
	}

	// 1. Global npm list (Linux & Windows).
	npmBin := "/usr/bin/npm"
	if runtime.GOOS == "windows" {
		if found, err := exec.LookPath("npm.cmd"); err == nil {
			npmBin = found
		} else {
			npmBin = ""
		}
	}
	if npmBin != "" && runtime.GOOS != "windows" {
		raw := runBoundedVersionCmd(ctx, npmBin, "list", "--global", "--json", "--depth=0")
		var root struct {
			Dependencies map[string]struct {
				Version string `json:"version"`
			} `json:"dependencies"`
		}
		if json.Unmarshal([]byte(raw), &root) == nil {
			for name, item := range root.Dependencies {
				add(Component{Ecosystem: "npm", Name: name, Version: item.Version, InstallPath: npmBin})
			}
		}
	}
	if runtime.GOOS == "windows" {
		if appData := os.Getenv("APPDATA"); appData != "" {
			for _, c := range scanNodeModulesDir(filepath.Join(appData, "npm", "node_modules")) {
				add(c)
			}
		}
	}

	// 2. Running Node.js processes: read project package-lock.json & node_modules (zero execution!).
	procs := discoverRunningProcesses(ctx)
	seenDirs := map[string]bool{}
	for _, p := range procs {
		if ctx.Err() != nil {
			break
		}
		lower := strings.ToLower(p.Name)
		if lower != "node" && lower != "node.exe" && !strings.Contains(lower, "pm2") &&
			lower != "bun" && lower != "bun.exe" && lower != "deno" && lower != "deno.exe" {
			continue
		}
		dirs := InferAppWorkDirs(p.Name, p.Args)
		if p.WorkDir != "" {
			dirs = append([]string{p.WorkDir}, dirs...)
		}
		for _, arg := range p.Args[min(1, len(p.Args)):] {
			if strings.HasSuffix(arg, ".js") || strings.HasSuffix(arg, ".mjs") || strings.HasSuffix(arg, ".cjs") || strings.HasSuffix(arg, ".ts") {
				scriptPath := arg
				if !filepath.IsAbs(scriptPath) && p.WorkDir != "" {
					scriptPath = filepath.Join(p.WorkDir, scriptPath)
				}
				dirs = append(dirs, filepath.Dir(scriptPath), filepath.Dir(filepath.Dir(scriptPath)))
			}
		}
		for _, startDir := range dirs {
			cur := filepath.Clean(startDir)
			for depth := 0; depth < 4 && cur != "" && cur != "/" && cur != "."; depth++ {
				if !seenDirs[cur] {
					seenDirs[cur] = true
					lockPath := filepath.Join(cur, "package-lock.json")
					if data, err := readSmallRegularFile(lockPath, 8<<20); err == nil {
						if comps, pErr := ParsePackageLockJSON(bytes.NewReader(data), lockPath); pErr == nil {
							for _, c := range comps {
								add(c)
							}
						}
					}
					for _, c := range ParseNodeLockAndModules(cur) {
						add(c)
					}
					for _, c := range scanNodeModulesDir(filepath.Join(cur, "node_modules")) {
						add(c)
					}
				}
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
			}
		}
	}
	// 3. Full-disk silent discovery of ALL package-lock.json & top-level node_modules across all drives/mounts.
	idx := diskscan.BuildHostIndex(ctx, priorityDirsFromProcs(procs), 0)
	for _, lockPath := range idx.PackageLockFiles {
		if ctx.Err() != nil {
			break
		}
		dir := filepath.Clean(filepath.Dir(lockPath))
		if seenDirs[dir] {
			continue
		}
		seenDirs[dir] = true
		if data, err := readSmallRegularFile(lockPath, 8<<20); err == nil {
			if comps, pErr := ParsePackageLockJSON(bytes.NewReader(data), lockPath); pErr == nil {
				for _, c := range comps {
					add(c)
				}
			}
		}
	}
	for _, nmDir := range idx.NodeModulesDirs {
		if ctx.Err() != nil {
			break
		}
		parent := filepath.Clean(filepath.Dir(nmDir))
		if seenDirs[parent] {
			continue
		}
		seenDirs[parent] = true
		for _, c := range scanNodeModulesDir(nmDir) {
			add(c)
		}
	}
	return out, nil
}

// ParseComposerLock reads PHP Composer lockfiles (Laravel, ThinkPHP, Symfony, Yii, PHPMailer, Guzzle, etc.).
func ParseComposerLock(r io.Reader, installPath string) ([]Component, error) {
	data, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := make([]Component, 0, len(doc.Packages))
	for _, pkg := range doc.Packages {
		if len(out) >= 5000 {
			break
		}
		name := sanitizeField(pkg.Name, 256)
		ver := strings.TrimPrefix(sanitizeField(pkg.Version, 128), "v")
		if name != "" && ver != "" {
			out = append(out, Component{Ecosystem: "composer", Name: name, Version: ver, InstallPath: sanitizeField(installPath, 1024)})
		}
	}
	return out, nil
}

// ParseWordPressVersion extracts $wp_version from wp-includes/version.php.
func ParseWordPressVersion(r io.Reader, installPath string) (Component, bool) {
	data, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return Component{}, false
	}
	if m := reWPVersion.FindSubmatch(data); len(m) == 2 {
		return Component{
			Ecosystem:   "php",
			Name:        "wordpress",
			Version:     sanitizeField(string(m[1]), 128),
			InstallPath: sanitizeField(installPath, 1024),
		}, true
	}
	return Component{}, false
}

// ParseDotnetDepsJSON parses .NET / ASP.NET Core *.deps.json libraries (Name/Version).
func ParseDotnetDepsJSON(r io.Reader, installPath string) ([]Component, error) {
	data, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Libraries map[string]struct {
			Type string `json:"type"`
		} `json:"libraries"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Component
	for key, info := range doc.Libraries {
		if len(out) >= 5000 {
			break
		}
		if info.Type != "" && info.Type != "package" && info.Type != "project" {
			continue
		}
		name, ver, ok := strings.Cut(key, "/")
		if !ok {
			continue
		}
		name = sanitizeField(name, 256)
		ver = sanitizeField(ver, 128)
		if name != "" && ver != "" {
			out = append(out, Component{Ecosystem: "nuget", Name: name, Version: ver, InstallPath: sanitizeField(installPath, 1024)})
		}
	}
	return out, nil
}

// ParseGemfileLock parses Ruby Bundler Gemfile.lock (rails, rack, puma, sidekiq, etc.).
func ParseGemfileLock(r io.Reader, installPath string) []Component {
	sc := bufio.NewScanner(io.LimitReader(r, 2<<20))
	inSpecs := false
	var out []Component
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "specs:" {
			inSpecs = true
			continue
		}
		if inSpecs && len(line) > 0 && line[0] != ' ' {
			inSpecs = false
			continue
		}
		if !inSpecs {
			continue
		}
		if m := reGemSpecLine.FindStringSubmatch(line); len(m) == 3 {
			out = append(out, Component{
				Ecosystem:   "gem",
				Name:        sanitizeField(m[1], 256),
				Version:     sanitizeField(m[2], 128),
				InstallPath: sanitizeField(installPath, 1024),
			})
			if len(out) >= 5000 {
				break
			}
		}
	}
	return out
}

// collectWebFrameworks inspects running Go binaries (via stdlib debug/buildinfo, zero exec!),
// PHP Composer/WordPress apps, .NET *.deps.json, and Ruby Gemfile.lock files.
func collectWebFrameworks(ctx context.Context) ([]Component, error) {
	procs := discoverRunningProcesses(ctx)
	var out []Component
	seen := map[string]bool{}
	add := func(c Component) {
		c.Name = sanitizeField(c.Name, 512)
		c.Version = sanitizeField(c.Version, 256)
		c.InstallPath = sanitizeField(c.InstallPath, 1024)
		if c.Name == "" || c.Version == "" {
			return
		}
		k := c.Ecosystem + "\x00" + strings.ToLower(c.Name) + "\x00" + c.Version + "\x00" + c.InstallPath
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, c)
	}

	// 1. Go embedded buildinfo modules from running Go binaries (Gin, Echo, gRPC, x/net, x/crypto, k8s, etc.).
	seenExe := map[string]bool{}
	goInspected := 0
	for _, p := range procs {
		if ctx.Err() != nil || goInspected >= 64 {
			break
		}
		if p.ExePath == "" || seenExe[p.ExePath] {
			continue
		}
		seenExe[p.ExePath] = true
		bi, err := buildinfo.ReadFile(p.ExePath)
		if err != nil || bi == nil {
			continue
		}
		goInspected++
		if goVer := strings.TrimPrefix(strings.TrimSpace(bi.GoVersion), "go"); goVer != "" {
			add(Component{Ecosystem: "runtime", Name: "go", Version: goVer, Architecture: runtime.GOARCH, InstallPath: p.ExePath})
		}
		if bi.Main.Path != "" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			add(Component{Ecosystem: "golang", Name: bi.Main.Path, Version: strings.TrimPrefix(bi.Main.Version, "v"), Architecture: runtime.GOARCH, InstallPath: p.ExePath})
		}
		for i, dep := range bi.Deps {
			if i >= 400 || dep == nil {
				break
			}
			mod := dep
			if dep.Replace != nil {
				mod = dep.Replace
			}
			if mod.Path == "" || mod.Version == "" || mod.Version == "(devel)" {
				continue
			}
			add(Component{Ecosystem: "golang", Name: mod.Path, Version: strings.TrimPrefix(mod.Version, "v"), Architecture: runtime.GOARCH, InstallPath: p.ExePath})
		}
	}

	// 2. Collect immediate running-process application directories (Phase 1 hot hits).
	// Phase 4 below sweeps the ENTIRE local disk across every drive/mount with zero hardcoded folder assumptions.
	appDirs := []string{}
	seenDir := map[string]bool{}
	addDir := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		cleaned := filepath.Clean(d)
		if seenDir[cleaned] {
			return
		}
		if st, err := os.Stat(cleaned); err == nil && st.IsDir() {
			seenDir[cleaned] = true
			appDirs = append(appDirs, cleaned)
		}
	}
	for _, p := range procs {
		if p.WorkDir != "" {
			addDir(p.WorkDir)
		}
		for _, inferred := range InferAppWorkDirs(p.Name, p.Args) {
			addDir(inferred)
		}
		if wr := p.Env["WEBROOT"]; wr != "" {
			addDir(wr)
		}
		if p.ExePath != "" {
			lower := strings.ToLower(p.Name)
			if strings.Contains(lower, "dotnet") || strings.Contains(lower, "w3wp") ||
				strings.Contains(lower, "iisexpress") || strings.Contains(lower, "kestrel") ||
				strings.Contains(lower, "php") || strings.Contains(lower, "ruby") ||
				strings.Contains(lower, "nginx") || strings.Contains(lower, "httpd") || strings.Contains(lower, "apache") {
				addDir(filepath.Dir(p.ExePath))
			}
		}
	}
	for _, webRoot := range discoverWebServerRoots() {
		addDir(webRoot)
	}

	// 3. Inspect each candidate app directory for PHP composer/installed.json/source constants, WordPress, .NET *.deps.json, Ruby Gemfile.lock.
	for _, dir := range appDirs {
		if ctx.Err() != nil {
			break
		}
		for _, c := range inspectPHPDir(dir) {
			add(c)
		}
		gemPath := filepath.Join(dir, "Gemfile.lock")
		if data, err := readSmallRegularFile(gemPath, 2<<20); err == nil {
			for _, c := range ParseGemfileLock(bytes.NewReader(data), gemPath) {
				add(c)
			}
		}
		if entries, err := os.ReadDir(dir); err == nil {
			for i, ent := range entries {
				if i >= 200 || ent.IsDir() {
					continue
				}
				if strings.HasSuffix(strings.ToLower(ent.Name()), ".deps.json") {
					depsPath := filepath.Join(dir, ent.Name())
					if data, rErr := readSmallRegularFile(depsPath, 8<<20); rErr == nil {
						if comps, pErr := ParseDotnetDepsJSON(bytes.NewReader(data), depsPath); pErr == nil {
							for _, c := range comps {
								add(c)
							}
						}
					}
				}
			}
		}
	}

	// 4. Full-disk silent discovery of ALL PHP Composer, WordPress, .NET *.deps.json, and Ruby Gemfile.lock across all drives/mounts.
	idx := diskscan.BuildHostIndex(ctx, priorityDirsFromProcs(procs), 0)
	for _, composerPath := range idx.ComposerLockFiles {
		if ctx.Err() != nil {
			break
		}
		if data, err := readSmallRegularFile(composerPath, 8<<20); err == nil {
			if comps, pErr := ParseComposerLock(bytes.NewReader(data), composerPath); pErr == nil {
				for _, c := range comps {
					add(c)
				}
			}
		}
	}
	for _, wpPath := range idx.WordPressVersionFiles {
		if ctx.Err() != nil {
			break
		}
		if data, err := readSmallRegularFile(wpPath, 64<<10); err == nil {
			if comp, ok := ParseWordPressVersion(bytes.NewReader(data), wpPath); ok {
				add(comp)
			}
		}
	}
	for _, gemPath := range idx.GemfileLockFiles {
		if ctx.Err() != nil {
			break
		}
		if data, err := readSmallRegularFile(gemPath, 2<<20); err == nil {
			for _, c := range ParseGemfileLock(bytes.NewReader(data), gemPath) {
				add(c)
			}
		}
	}
	for _, depsPath := range idx.DotnetDepsFiles {
		if ctx.Err() != nil {
			break
		}
		if data, rErr := readSmallRegularFile(depsPath, 8<<20); rErr == nil {
			if comps, pErr := ParseDotnetDepsJSON(bytes.NewReader(data), depsPath); pErr == nil {
				for _, c := range comps {
					add(c)
				}
			}
		}
	}

	return out, nil
}
