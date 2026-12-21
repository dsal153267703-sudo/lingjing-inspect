//go:build linux

package guard

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestSupervisedChildRefusesRootIdentity(t *testing.T) {
	for _, supervisor := range []*Supervisor{nil, {}, {AgentUID: 1001}, {AgentGID: 1001}} {
		cmd := exec.Command("id", "-u")
		exited, cleanup, err := startSupervisedChild(cmd, supervisor)
		if err == nil || exited != nil {
			t.Fatalf("accepted root or incomplete Agent identity: supervisor=%+v err=%v", supervisor, err)
		}
		cleanup()
	}
}

func TestSupervisedChildRunsWithDedicatedIdentity(t *testing.T) {
	uid, gid := uint32(65534), uint32(65534)
	run := func(flag string) (string, error) {
		var output bytes.Buffer
		cmd := exec.Command("id", flag)
		cmd.Stdout = &output
		exited, cleanup, err := startSupervisedChild(cmd, &Supervisor{AgentUID: uid, AgentGID: gid})
		if err != nil {
			cleanup()
			return "", err
		}
		defer cleanup()
		if err := <-exited; err != nil {
			return "", err
		}
		if cmd.SysProcAttr.Credential.NoSetGroups || len(cmd.SysProcAttr.Credential.Groups) != 0 {
			t.Fatal("child did not request setgroups(0)")
		}
		return strings.TrimSpace(output.String()), nil
	}
	if os.Geteuid() != 0 {
		if got, err := run("-G"); err == nil {
			t.Fatalf("non-root Guard unexpectedly launched an Agent after privileged setgroups(0): %q", got)
		}
		return
	}
	if got, err := run("-u"); err != nil || got != strconv.FormatUint(uint64(uid), 10) {
		t.Fatalf("child UID=%q, want %d: %v", got, uid, err)
	}
	if got, err := run("-G"); err != nil || got != strconv.FormatUint(uint64(gid), 10) {
		t.Fatalf("child groups=%q, want only primary GID %d: %v", got, gid, err)
	}
}
