package collector

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ParseDPKG reads Deb822 paragraphs from a supplied status snapshot; it never
// opens host files or invokes dpkg. The last word of Status describes the
// current installation state; the first word is only the requested action.
func ParseDPKG(r io.Reader) ([]Component, error) {
	return parseDPKG(r, 64<<20)
}

func parseDPKG(r io.Reader, maxBytes int64) ([]Component, error) {
	if r == nil {
		return nil, errors.New("dpkg status: missing reader")
	}
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	scan := bufio.NewScanner(limited)
	scan.Buffer(make([]byte, 4096), 1<<20)
	components := make([]Component, 0)
	var fields map[string]string
	var previous string
	var paragraph, line int
	finish := func() error {
		if fields == nil {
			return nil
		}
		parts := strings.Fields(fields["status"])
		if len(parts) != 3 {
			return fmt.Errorf("dpkg status: paragraph %d: expected three Status words", paragraph)
		}
		if parts[2] == "installed" {
			if fields["package"] == "" || fields["version"] == "" {
				return fmt.Errorf("dpkg status: paragraph %d: installed package requires Package and Version", paragraph)
			}
			components = append(components, Component{
				Ecosystem: "deb", Name: fields["package"], Version: fields["version"], Architecture: fields["architecture"],
			})
		}
		fields = nil
		previous = ""
		return nil
	}
	for scan.Scan() {
		line++
		s := scan.Text()
		if limited.N == 0 {
			return nil, errors.New("dpkg status: snapshot exceeds input limit")
		}
		if s == "" {
			if err := finish(); err != nil {
				return nil, err
			}
			continue
		}
		if s[0] == ' ' || s[0] == '\t' {
			if previous == "" {
				return nil, fmt.Errorf("dpkg status: line %d: orphan continuation", line)
			}
			if _, scalar := fields[previous]; scalar {
				return nil, fmt.Errorf("dpkg status: line %d: invalid continuation for %s", line, previous)
			}
			continue
		}
		name, value, ok := strings.Cut(s, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return nil, fmt.Errorf("dpkg status: line %d: malformed field", line)
		}
		if fields == nil {
			paragraph++
			if paragraph > 250000 {
				return nil, errors.New("dpkg status: too many paragraphs")
			}
			fields = make(map[string]string, 4)
		}
		previous = strings.ToLower(name)
		switch previous {
		case "package", "version", "architecture", "status":
			if _, duplicate := fields[previous]; duplicate {
				return nil, fmt.Errorf("dpkg status: line %d: duplicate %s", line, previous)
			}
			fields[previous] = strings.TrimSpace(value)
		}
	}
	if err := scan.Err(); err != nil {
		return nil, fmt.Errorf("dpkg status: line %d: %w", line+1, err)
	}
	if err := finish(); err != nil {
		return nil, err
	}
	return components, nil
}
