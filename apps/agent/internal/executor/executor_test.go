package executor

import (
	"bytes"
	"context"
	"runtime"
	"testing"
)

func TestOnlyBuiltInTemplates(t *testing.T) {
	for _, unsafe := range []struct{ kind, name string }{
		{"readonly_cmd", "rm -rf /"}, {"readonly_cmd", "sh"}, {"file_read", "../../secrets"},
		{"reg_query", "HKCU"}, {"port_probe", "192.0.2.1:22"}, {"custom", "os-version"},
	} {
		if Allowed(unsafe.kind, unsafe.name) {
			t.Fatalf("approved unsafe template %q/%q", unsafe.kind, unsafe.name)
		}
		if data, err := Execute(context.Background(), unsafe.kind, unsafe.name, 1000); err == nil || data != nil {
			t.Fatalf("executed unsafe template %q/%q", unsafe.kind, unsafe.name)
		}
	}
	if !Allowed("readonly_cmd", "os-version") || !Allowed("port_probe", "listening-ports") {
		t.Fatal("missing fixed read-only templates")
	}
	if runtime.GOOS == "linux" && !Allowed("file_read", "os-release") {
		t.Fatal("approved Linux file not available")
	}
}

func TestOutputBoundAndTimeout(t *testing.T) {
	var out limitedBuffer
	input := bytes.Repeat([]byte{'a'}, MaxOutput+1)
	if n, err := out.Write(input); n != len(input) || err != nil || !out.exceeded || len(out.bytes) != MaxOutput {
		t.Fatalf("output cap: n=%d err=%v exceeded=%t len=%d", n, err, out.exceeded, len(out.bytes))
	}
	for _, timeout := range []int{0, -1, 300001} {
		if data, err := Execute(context.Background(), "readonly_cmd", "os-version", timeout); err == nil || data != nil {
			t.Fatalf("accepted timeout %d", timeout)
		}
	}
}
