//go:build windows

package bootid

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/google/uuid"
	"golang.org/x/sys/windows"
)

// SystemBootEnvironmentInformation (0x5a) contains the kernel boot GUID at
// offset zero on Windows 8 and later. Using that GUID avoids the collisions
// and clock corrections possible with a wall-clock-minus-uptime estimate.
const systemBootEnvironmentInformation = 0x5a

type bootEnvironmentInformation struct {
	Identifier   windows.GUID
	FirmwareType uint32
	_            uint32
	BootFlags    uint64
}

var querySystemInformation = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQuerySystemInformation")

// Current returns the OS loader's real per-boot GUID. A failed query is not
// silently replaced by the enrollment ID for signed shutdown evidence.
func Current() (string, error) {
	if err := querySystemInformation.Find(); err != nil {
		return "", fmt.Errorf("find NtQuerySystemInformation: %w", err)
	}
	var info bootEnvironmentInformation
	status, _, _ := querySystemInformation.Call(
		systemBootEnvironmentInformation,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
		0,
	)
	if int32(status) < 0 {
		return "", fmt.Errorf("query Windows boot identifier: NTSTATUS %#x", uint32(status))
	}
	parsed, err := uuid.Parse(info.Identifier.String())
	if err != nil || parsed == uuid.Nil {
		return "", errors.New("Windows returned an empty boot identifier")
	}
	return parsed.String(), nil
}
