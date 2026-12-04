//go:build linux

package protection

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestLogindShutdownSignalClassification(t *testing.T) {
	valid := &dbus.Signal{Name: "org.freedesktop.login1.Manager.PrepareForShutdown", Path: dbus.ObjectPath("/org/freedesktop/login1"), Body: []interface{}{true}}
	if !isShutdownSignal(valid) {
		t.Fatal("active logind shutdown missed")
	}
	for _, event := range []*dbus.Signal{
		nil,
		{Name: valid.Name, Path: valid.Path, Body: []interface{}{false}},
		{Name: "org.freedesktop.login1.Manager.PrepareForSleep", Path: valid.Path, Body: []interface{}{true}},
		{Name: valid.Name, Path: dbus.ObjectPath("/wrong"), Body: []interface{}{true}},
		{Name: valid.Name, Path: valid.Path, Body: []interface{}{}},
		{Name: valid.Name, Path: valid.Path, Body: []interface{}{1}},
	} {
		if isShutdownSignal(event) {
			t.Fatalf("incorrect shutdown event: %#v", event)
		}
	}
}

func TestSystemdStoppingClassification(t *testing.T) {
	for _, tc := range []struct {
		output string
		want   bool
	}{
		{"stopping\n", true},
		{"stopping\r\n", true},
		{"running\n", false},
		{"degraded\n", false},
		{"maintenance\n", false},
		{"offline\n", false},
		{"stopping\nother-state", false},
		{"", false},
	} {
		if got := isSystemdStopping(tc.output); got != tc.want {
			t.Fatalf("systemctl output %q: got %t, want %t", tc.output, got, tc.want)
		}
	}
}
