package collector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ParseNPMPackage reads one installed package's package.json, not a lockfile.
// Only the declared name and version are retained; lifecycle scripts are data.
func ParseNPMPackage(r io.Reader) ([]Component, error) {
	if r == nil {
		return nil, errors.New("missing package.json reader")
	}
	const maxBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read package.json: %w", err)
	}
	if len(data) > maxBytes || !utf8.Valid(data) {
		return nil, errors.New("package.json too large or not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("expected package.json object")
	}
	var c Component
	c.Ecosystem = "npm"
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("invalid package.json key: %w", err)
		}
		var field *string
		switch key {
		case "name":
			field = &c.Name
		case "version":
			field = &c.Version
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, fmt.Errorf("invalid package.json value: %w", err)
			}
			continue
		}
		if *field != "" {
			return nil, fmt.Errorf("duplicate package.json %s", key)
		}
		if err := dec.Decode(field); err != nil || *field == "" || len(*field) > 256 || strings.IndexFunc(*field, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return nil, fmt.Errorf("invalid package.json %s", key)
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("unterminated package.json")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing package.json content")
	}
	if c.Name == "" || c.Version == "" {
		return nil, errors.New("missing package name or version")
	}
	return []Component{c}, nil
}
