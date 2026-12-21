//go:build linux

package guard

import (
	"errors"
	"os/exec"
	"runtime"
	"syscall"
)

// startSupervisedChild starts sentinel-agent on a dedicated locked OS thread
// with Pdeathsig=SIGKILL so that if sentinel-guard is ever force-killed, the
// Linux kernel immediately reaps the child and prevents orphaned socket/IPC
// collisions when systemd restarts sentinel-guard.
func startSupervisedChild(cmd *exec.Cmd, supervisor *Supervisor) (<-chan error, func(), error) {
	if supervisor == nil || supervisor.AgentUID == 0 || supervisor.AgentGID == 0 {
		return nil, func() {}, errors.New("Agent must run as a dedicated non-root UID/GID")
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	cmd.SysProcAttr.Credential = &syscall.Credential{
		Uid:    supervisor.AgentUID,
		Gid:    supervisor.AgentGID,
		Groups: []uint32{}, // force setgroups(0) before dropping root
	}

	started := make(chan error, 1)
	exited := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		started <- nil
		exited <- cmd.Wait()
	}()
	if err := <-started; err != nil {
		return nil, func() {}, err
	}
	return exited, func() {}, nil
}
