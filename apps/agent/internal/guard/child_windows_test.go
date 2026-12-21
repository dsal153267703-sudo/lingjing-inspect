//go:build windows

package guard

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestStartSupervisedChildFailsClosedWhenJobAssignmentFails(t *testing.T) {
	if os.Getenv("SENTINEL_GUARD_JOB_TEST_CHILD") == "1" {
		time.Sleep(30 * time.Second)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestStartSupervisedChildFailsClosedWhenJobAssignmentFails$")
	cmd.Env = append(os.Environ(), "SENTINEL_GUARD_JOB_TEST_CHILD=1")
	start := time.Now()
	exited, cleanup, err := startSupervisedChildWithAssignment(cmd, func(pid int) (func(), error) {
		if pid <= 0 {
			t.Fatal("child PID was not created")
		}
		return nil, errors.New("simulated Job assignment failure")
	})
	if err == nil || !strings.Contains(err.Error(), "bind agent to kill-on-close Job") || exited != nil {
		t.Fatalf("assignment failure was not returned: exited=%v err=%v", exited, err)
	}
	cleanup()
	if cmd.ProcessState == nil || cmd.ProcessState.Success() {
		t.Fatal("unprotected child was not killed and waited")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("unprotected child did not terminate promptly: %s", elapsed)
	}
}

func TestAssignKillOnCloseJobRejectsInvalidPID(t *testing.T) {
	cleanup, err := assignKillOnCloseJob(0)
	if err == nil || cleanup != nil {
		t.Fatal("invalid PID must not produce a no-op successful cleanup")
	}
}

func TestRestrictedAgentTokenRejectsUntrustedSID(t *testing.T) {
	token, err := restrictedAgentToken("S-1-5-18")
	if err == nil || token != 0 {
		if token != 0 {
			_ = token.Close()
		}
		t.Fatal("accepted SYSTEM in place of the required Restricted Code SID")
	}
}

func TestSupervisedChildFailsClosedWithoutSupervisor(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	exited, cleanup, err := startSupervisedChild(cmd, nil)
	if err == nil || exited != nil || cmd.Process != nil {
		t.Fatalf("started unisolated Agent child: err=%v process=%v", err, cmd.Process)
	}
	cleanup()
}
