//go:build windows

package bootid

import (
	"testing"

	"github.com/google/uuid"
)

func TestCurrentMatchesStableWindowsBootGUID(t *testing.T) {
	first, err := Current()
	if err != nil {
		t.Fatalf("real Windows boot GUID unavailable; signed shutdown must fail closed: %v", err)
	}
	parsed, err := uuid.Parse(first)
	if err != nil || parsed == uuid.Nil || parsed.String() != first {
		t.Fatalf("invalid Windows boot GUID %q: %v", first, err)
	}
	second, err := Current()
	if err != nil || second != first {
		t.Fatalf("Windows boot GUID changed within one boot: first %q, second %q, err %v", first, second, err)
	}
}
