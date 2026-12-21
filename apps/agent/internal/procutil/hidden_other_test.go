//go:build !windows

package procutil

import (
	"os/exec"
	"strings"
	"testing"
)

func TestConfigureSilentDetachesControllingTTY(t *testing.T) {
	cmd := exec.Command("/bin/true")
	ConfigureSilent(cmd)
	if cmd.Stdin != nil {
		t.Fatal("expected Stdin to be nil (/dev/null)")
	}
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setsid {
		t.Fatal("expected Setsid=true to detach from controlling terminal")
	}
	hasDumb := false
	for _, kv := range cmd.Env {
		if strings.EqualFold(kv, "TERM=dumb") {
			hasDumb = true
			break
		}
	}
	if !hasDumb {
		t.Fatal("expected TERM=dumb in silent subprocess environment")
	}
}
