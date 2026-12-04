package collector

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestJARFoldedMain(t *testing.T) {
	// The split inside a multibyte UTF-8 rune must survive unfolding.
	for _, eol := range []string{"\r\n", "\n", "\r"} {
		s := strings.Join([]string{
			"Manifest-Version: 1.0", "Implementation-Title: Library \xc3", " \xa9",
			"implementation-version: 1.", " 2", "", "Name: embedded",
			"Implementation-Title: other", "Implementation-Version: 9", "",
		}, eol)
		got, err := ParseJARManifest(iotest.OneByteReader(strings.NewReader(s)))
		want := Component{Ecosystem: "other", Name: "Library é", Version: "1.2"}
		if err != nil || len(got) != 1 || got[0] != want {
			t.Fatalf("%q: got %+v, %v; want %+v", eol, got, err, want)
		}
	}
}

func TestJARMissingOrScopedFields(t *testing.T) {
	for _, s := range []string{"", "Implementation-Title: only", "Manifest-Version: 1.0\n\nName: embedded\nImplementation-Title: not-main\nImplementation-Version: 2"} {
		got, err := ParseJARManifest(strings.NewReader(s))
		if err != nil || len(got) != 0 {
			t.Fatalf("incomplete manifest: %+v, %v", got, err)
		}
	}
	got, err := ParseJARManifest(strings.NewReader("Implementation-Title: standalone\nImplementation-Version: 2"))
	if err != nil || len(got) != 1 || got[0].Version != "2" {
		t.Fatalf("unterminated final line: %+v, %v", got, err)
	}
}

func TestJARRejectsAmbiguousOrInvalidData(t *testing.T) {
	for _, data := range []string{
		" continuation\n", "NoSeparator\n", "A B: x\n",
		"Implementation-Title: a\nIMPLEMENTATION-TITLE: b\n",
		"Implementation-Version: 1\nimplementation-version: 1",
		"Implementation-Title: x\x00\nImplementation-Version: 3",
		"Implementation-Title: \xff\nImplementation-Version: 3",
		strings.Repeat("a", jarLineLimit+10),
		"Implementation-Title: " + strings.Repeat("a", 5000) + "\n " + strings.Repeat("b", 5000),
		strings.Repeat("X: abcdefgh\n", jarMainLimit/12+1),
	} {
		if got, err := ParseJARManifest(strings.NewReader(data)); err == nil || len(got) != 0 {
			t.Fatalf("%d-byte invalid input: %+v, %v", len(data), got, err)
		}
	}
}

func TestJARReadFailureDoesNotReturnPartialComponent(t *testing.T) {
	want := errors.New("fixture input failure")
	r := io.MultiReader(strings.NewReader("Implementation-Title: test\nImplementation-Version: 1\n"), iotest.ErrReader(want))
	got, err := ParseJARManifest(r)
	if !errors.Is(err, want) || len(got) != 0 {
		t.Fatalf("got %+v, %v; want original read error", got, err)
	}
}
