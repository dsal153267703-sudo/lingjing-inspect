package collector

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

func TestNPMPackage(t *testing.T) {
	cs, err := ParseNPMPackage(strings.NewReader(`{"name":"@example/demo","scripts":{"install":"unused"},"dependencies":{"uninstalled":"*"},"version":"2.0.1-beta.1"}`))
	if err != nil || len(cs) != 1 || cs[0] != (Component{Ecosystem: "npm", Name: "@example/demo", Version: "2.0.1-beta.1"}) {
		t.Fatalf("components=%v, err=%v", cs, err)
	}
}
func TestNPMRejectsAmbiguousOrUnboundedInput(t *testing.T) {
	for _, input := range []string{`{}`, `[]`, `{"name":"x","version":7}`, `{"name":"x","version":"1","version":"2"}`, `{"name":"x","version":"1"}{}`, `{"name":"x","version":"1","extra":`, `{"name":"x\n","version":"1"}`, strings.Repeat(" ", 1<<20+1)} {
		if cs, err := ParseNPMPackage(strings.NewReader(input)); err == nil || cs != nil {
			t.Fatalf("input of length %d: components=%v err=%v", len(input), cs, err)
		}
	}
}
func TestNPMPreservesReadError(t *testing.T) {
	bad := errors.New("fixture reader failed")
	if cs, err := ParseNPMPackage(iotest.ErrReader(bad)); cs != nil || !errors.Is(err, bad) {
		t.Fatalf("components=%v, err=%v", cs, err)
	}
}
