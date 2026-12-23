package collector

import "strings"

// RunningProcess describes a bounded read-only snapshot of a local process used
// to locate installed middlewares, runtimes, and application directories without
// relying solely on OS package managers and without ever stopping or injecting
// into the target process.
type RunningProcess struct {
	PID         int
	StartMarker string
	Name        string
	ExePath     string
	WorkDir     string
	Args        []string
	Env         map[string]string
	MappedFiles []string
}

// IsRuntimeFrameworkProcess returns true when the process name corresponds to an
// application runtime, web server, database, or middleware whose command line,
// mapped libraries, or runtime-home environment variables should be inspected
// read-only for zero-downtime framework version discovery.
func IsRuntimeFrameworkProcess(name string) bool {
	lower := strings.ToLower(name)
	for _, token := range []string{
		"java", "node", "python", "uvicorn", "gunicorn", "celery",
		"dotnet", "w3wp", "iisexpress", "kestrel", "php", "ruby", "puma", "unicorn",
		"nginx", "openresty", "httpd", "apache", "caddy", "traefik", "envoy",
		"redis", "mysqld", "mariadbd", "postgres", "mongod",
		"tomcat", "nacos", "jetty", "weblogic", "tongweb",
		"bun", "deno", "pm2", "spring",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// SplitWindowsCommandLine tokenizes a Windows command line string into argv
// elements using standard Windows double-quote escaping rules, bounded to 64
// arguments and 32 KiB so malformed or huge command lines stay cheap and safe.
func SplitWindowsCommandLine(cmdline string) []string {
	if len(cmdline) > 32768 {
		cmdline = cmdline[:32768]
	}
	const maxArgs = 64
	args := make([]string, 0, 8)
	var cur strings.Builder
	inQuotes := false
	inToken := false

	for i := 0; i < len(cmdline); i++ {
		ch := cmdline[i]
		if ch == '\\' {
			// Count consecutive backslashes; they only escape a following '"'.
			bs := 0
			for i < len(cmdline) && cmdline[i] == '\\' {
				bs++
				i++
			}
			if i < len(cmdline) && cmdline[i] == '"' {
				for k := 0; k < bs/2; k++ {
					cur.WriteByte('\\')
				}
				if bs%2 == 1 {
					cur.WriteByte('"')
					inToken = true
				} else {
					inQuotes = !inQuotes
					inToken = true
				}
			} else {
				for k := 0; k < bs; k++ {
					cur.WriteByte('\\')
				}
				inToken = true
				i--
			}
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			inToken = true
			continue
		}
		if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') && !inQuotes {
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
				if len(args) >= maxArgs {
					return args
				}
			}
			continue
		}
		cur.WriteByte(ch)
		inToken = true
	}
	if inToken && len(args) < maxArgs {
		args = append(args, cur.String())
	}
	return args
}
