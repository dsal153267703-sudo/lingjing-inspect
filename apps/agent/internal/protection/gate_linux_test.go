//go:build linux

package protection

import (
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestLogindShutdownSignalClassification(t *testing.T) {
	const logindOwner = ":1.42"
	valid := &dbus.Signal{Sender: logindOwner, Name: "org.freedesktop.login1.Manager.PrepareForShutdown", Path: dbus.ObjectPath("/org/freedesktop/login1"), Body: []interface{}{true}}
	if !isShutdownSignal(valid, logindOwner) {
		t.Fatal("active logind shutdown missed")
	}
	for _, event := range []*dbus.Signal{
		nil,
		{Sender: ":1.99", Name: valid.Name, Path: valid.Path, Body: []interface{}{true}},
		{Sender: "", Name: valid.Name, Path: valid.Path, Body: []interface{}{true}},
		{Sender: logindOwner, Name: valid.Name, Path: valid.Path, Body: []interface{}{false}},
		{Sender: logindOwner, Name: "org.freedesktop.login1.Manager.PrepareForSleep", Path: valid.Path, Body: []interface{}{true}},
		{Sender: logindOwner, Name: valid.Name, Path: dbus.ObjectPath("/wrong"), Body: []interface{}{true}},
		{Sender: logindOwner, Name: valid.Name, Path: valid.Path, Body: []interface{}{}},
		{Sender: logindOwner, Name: valid.Name, Path: valid.Path, Body: []interface{}{1}},
	} {
		if isShutdownSignal(event, logindOwner) {
			t.Fatalf("incorrect shutdown event: %#v", event)
		}
	}
	if isShutdownSignal(valid, "") || isShutdownSignal(valid, ":1.99") {
		t.Fatal("shutdown accepted without the current logind owner")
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
