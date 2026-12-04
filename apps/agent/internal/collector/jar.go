package collector

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	jarMainLimit  = 256 << 10
	jarLineLimit  = 8 << 10
	jarFieldLimit = 8 << 10
)

// jarPhysicalLine includes the terminator so the main-section byte budget
// includes blank lines and both bytes of CRLF, independent of read chunking.
func jarPhysicalLine(data []byte, eof bool) (int, []byte, error) {
	if end := bytes.IndexAny(data, "\r\n"); end >= 0 {
		n := end + 1
		if data[end] == '\r' {
			if n == len(data) && !eof {
				return 0, nil, nil
			}
			if n < len(data) && data[n] == '\n' {
				n++
			}
		}
		return n, data[:n], nil
	}
	if eof && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// ParseJARManifest reads the main section of an already-open MANIFEST.MF.
// Incomplete metadata produces no component. A manifest alone cannot establish
// Maven coordinates; never synthesize a Maven identity from a display title.
func ParseJARManifest(r io.Reader) ([]Component, error) {
	if r == nil {
		return nil, errors.New("JAR manifest: missing reader")
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), jarLineLimit+3)
	sc.Split(jarPhysicalLine)
	fields := map[string]*strings.Builder{}
	var key string
	var total int
	for sc.Scan() {
		raw := sc.Bytes()
		total += len(raw)
		line := bytes.TrimRight(raw, "\r\n")
		if total > jarMainLimit || len(line) > jarLineLimit {
			return nil, errors.New("JAR manifest: main section or physical line too large")
		}
		if len(line) == 0 {
			break // Named sections describe individual entries, not the JAR.
		}
		part := line
		if line[0] == ' ' {
			if key == "" {
				return nil, errors.New("JAR manifest: continuation without a header")
			}
			part = line[1:] // Unfold bytes before validating UTF-8.
		} else {
			header, value, ok := bytes.Cut(line, []byte(": "))
			if !ok || len(header) == 0 || len(header) > 70 {
				return nil, errors.New("JAR manifest: invalid header")
			}
			for i, c := range header {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || i > 0 && (c == '-' || c == '_')) {
					return nil, errors.New("JAR manifest: invalid header name")
				}
			}
			key = strings.ToLower(string(header))
			part = value
			if key == "implementation-title" || key == "implementation-version" {
				if _, duplicate := fields[key]; duplicate {
					return nil, fmt.Errorf("JAR manifest: duplicate %s", key)
				}
				fields[key] = new(strings.Builder)
			}
		}
		if dest := fields[key]; dest != nil {
			if len(part) > jarFieldLimit-dest.Len() {
				return nil, errors.New("JAR manifest: component field too large")
			}
			dest.Write(part)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("JAR manifest: %w", err)
	}
	attr := func(key string) string {
		if value := fields[key]; value != nil {
			return value.String()
		}
		return ""
	}
	name, version := attr("implementation-title"), attr("implementation-version")
	for _, value := range []string{name, version} {
		if !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return nil, errors.New("JAR manifest: invalid component metadata")
		}
	}
	name, version = strings.TrimSpace(name), strings.TrimSpace(version)
	if name == "" || version == "" {
		return nil, nil
	}
	return []Component{{Ecosystem: "other", Name: name, Version: version}}, nil
}
