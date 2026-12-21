//go:build linux

package bootid

import (
	"errors"
	"os"
	"strings"

	"github.com/google/uuid"
)

// Current returns the kernel's per-boot UUID, not the enrollment fallback.
func Current() (string, error) {
	value, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	parsed, err := uuid.Parse(strings.TrimSpace(string(value)))
	if err != nil || parsed == uuid.Nil {
		return "", errors.New("invalid kernel boot identifier")
	}
	return parsed.String(), nil
}
