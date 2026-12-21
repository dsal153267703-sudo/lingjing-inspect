//go:build linux

package bootid

import (
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestCurrentMatchesKernelBootUUID(t *testing.T) {
	wantRaw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	want, err := uuid.Parse(strings.TrimSpace(string(wantRaw)))
	if err != nil || want == uuid.Nil {
		t.Fatalf("invalid kernel boot UUID: %v", err)
	}
	first, err := Current()
	if err != nil || first != want.String() {
		t.Fatalf("boot UUID mismatch: got %q, want %q, err %v", first, want.String(), err)
	}
	second, err := Current()
	if err != nil || second != first {
		t.Fatalf("boot UUID changed within one boot: first %q, second %q, err %v", first, second, err)
	}
}
