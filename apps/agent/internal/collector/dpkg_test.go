package collector

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

func TestDPKGInstalledStateNotRequestedAction(t *testing.T) {
	data := "Package: alpha\r\nStatus: hold ok installed\r\nVersion: 1:2.3-4\r\n" +
		"Architecture: arm64\r\nDescription: summary\r\n .\r\n detailed description\r\n\r\n" +
		"Package: removed\r\nStatus: deinstall ok config-files\r\n\r\n" +
		"Package: pending\r\nStatus: install ok unpacked\r\n\r\n" +
		"package: beta\r\nstatus: deinstall ok installed\r\nversion: 2\r\narchitecture: all"
	got, err := ParseDPKG(strings.NewReader(data))
	want := []Component{
		{Ecosystem: "deb", Name: "alpha", Version: "1:2.3-4", Architecture: "arm64"},
		{Ecosystem: "deb", Name: "beta", Version: "2", Architecture: "all"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v, %v; want %#v", got, err, want)
	}
}

func TestDPKGRejectsIncompleteOrAmbiguousSnapshots(t *testing.T) {
	prefix := "Package: good\nStatus: install ok installed\nVersion: 1\n\n"
	for name, input := range map[string]string{
		"orphan continuation": " bad",
		"missing colon":       "missing separator\n",
		"missing status":      "Package: broken\n",
		"missing version":     "Package: broken\nStatus: install ok installed",
		"missing package":     "Version: 1\nStatus: install ok installed",
		"bad status":          "Status: installed",
		"duplicate scalar":    "Status: install ok installed\nsTatus: install ok installed",
		"folded scalar":       "Package: x\n extra",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseDPKG(strings.NewReader(prefix + input))
			if err == nil || got != nil {
				t.Fatalf("unexpected partial result: %#v, %v", got, err)
			}
		})
	}
}

func TestDPKGInputLimitsAndIOFailure(t *testing.T) {
	input := "Package: a\nVersion: 1\nStatus: install ok installed\n"
	exact, err := parseDPKG(strings.NewReader(input), int64(len(input)))
	if err != nil || len(exact) != 1 {
		t.Fatalf("exact limit: %v, %v", exact, err)
	}
	over, err := parseDPKG(strings.NewReader(input+"\n"), int64(len(input)))
	if err == nil || over != nil {
		t.Fatalf("oversized input: %v, %v", over, err)
	}
	hugeLine := input + "Description: " + strings.Repeat("x", 1<<20)
	if got, err := ParseDPKG(strings.NewReader(hugeLine)); err == nil || got != nil {
		t.Fatalf("oversized line: %v, %v", got, err)
	}
	cause := errors.New("fixture read failed")
	got, err := ParseDPKG(io.MultiReader(strings.NewReader(input+"\n"), iotest.ErrReader(cause)))
	if got != nil || !errors.Is(err, cause) {
		t.Fatalf("read failure: %v, %v", got, err)
	}
	empty, err := ParseDPKG(strings.NewReader("\r\n\r\n"))
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty: %v, %v", empty, err)
	}
}
