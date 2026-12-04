package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestLiveScopeRejectsUnknownBeforeDiscovery(t *testing.T) {
	for _, scopes := range [][]string{nil, {}, {"custom"}, {"os_pkg", "os_pkg"}} {
		if got, err := Collect(context.Background(), scopes); err == nil || got != nil {
			t.Fatalf("accepted invalid scopes %#v: %#v %v", scopes, got, err)
		}
	}
}
func TestParseRPM(t *testing.T) {
	got, err := parseRPM([]byte("a\t1-2\tarm64\nb\t2\tx86_64\n"))
	want := []Component{{Ecosystem: "rpm", Name: "a", Version: "1-2", Architecture: "arm64"}, {Ecosystem: "rpm", Name: "b", Version: "2", Architecture: "x86_64"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	if got, err := parseRPM([]byte("bad\trow")); err == nil || got != nil {
		t.Fatalf("accepted malformed rpm row")
	}
}
func TestWindowsUninstallFixture(t *testing.T) {
	got := parseWindowsUninstall([]byte("HKEY_LOCAL_MACHINE\\A\r\n    DisplayName    REG_SZ    Fixture App\r\n    DisplayVersion    REG_SZ    1.2\r\n\r\nHKEY_LOCAL_MACHINE\\B\r\n    DisplayVersion    REG_SZ    2\r\n"))
	if len(got) != 1 || got[0].Name != "Fixture App" || got[0].Version != "1.2" {
		t.Fatalf("unexpected uninstall rows: %#v", got)
	}
}
func TestWindowsServiceFixture(t *testing.T) {
	data := []byte("SERVICE_NAME: EventLog\r\n DISPLAY_NAME: Windows Event Log\r\n STATE: 4 RUNNING\r\n\r\nSERVICE_NAME: Spooler\r\n")
	got := parseWindowsServices(data)
	if len(got) != 2 || got[0].Name != "EventLog" || got[1].Name != "Spooler" || got[0].Ecosystem != "windows_service" {
		t.Fatalf("unexpected service rows: %#v", got)
	}
}
func TestCollectionOutputIsJSONDataOnly(t *testing.T) {
	b, err := json.Marshal(Component{Ecosystem: "rpm", Name: "fixture", Version: "1"})
	if err != nil || !bytes.Contains(b, []byte("fixture")) || strings.Contains(string(b), "exec") {
		t.Fatalf("unexpected package data: %s %v", b, err)
	}
}
