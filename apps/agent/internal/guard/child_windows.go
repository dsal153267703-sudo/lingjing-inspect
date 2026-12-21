//go:build windows

package guard

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// startSupervisedChild launches sentinel-agent.exe and binds it to an anonymous
// Windows Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. Once
// assignment succeeds, force-termination of sentinel-guard.exe closes its
// private Job handle and the kernel terminates the child. The short interval
// between cmd.Start and Job assignment is not atomic and requires an isolated
// VM force-kill test; an assignment error must never be silently accepted.
func startSupervisedChild(cmd *exec.Cmd, supervisor *Supervisor) (<-chan error, func(), error) {
	if supervisor == nil {
		return nil, func() {}, errors.New("missing Guard supervisor")
	}
	token, err := restrictedAgentToken(supervisor.AgentRestrictedSID)
	if err != nil {
		// Never fall back to a LocalSystem child if the restriction cannot be
		// created. A SYSTEM child could read the Guard-only signing key.
		return nil, func() {}, err
	}
	defer token.Close()
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Token = syscall.Token(token)
	cmd.SysProcAttr.NoInheritHandles = true
	return startSupervisedChildWithAssignment(cmd, assignKillOnCloseJob)
}

var createRestrictedTokenProc = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

func restrictedAgentToken(configuredSID string) (windows.Token, error) {
	if configuredSID != "S-1-5-12" {
		return 0, errors.New("Agent restricted SID must be S-1-5-12")
	}
	var parent windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_DUPLICATE, &parent); err != nil {
		return 0, fmt.Errorf("open Guard process token: %w", err)
	}
	defer parent.Close()
	user, err := parent.GetTokenUser()
	if err != nil || user.User.Sid.String() != "S-1-5-18" {
		return 0, errors.New("Guard must launch Agent from LocalSystem")
	}
	// Windows evaluates both the normal SYSTEM SID and restricting SID set.
	// Restricted Code (RC) is granted only on Agent state/IPC; Guard private
	// files explicitly have neither RC, Everyone, AU nor BU ACEs. WD/AU/BU keep
	// access to ordinary System32 DLLs (which grant BUILTIN\Users RX, not WD/AU)
	// and the Guard IPC's read/write AU ACE.
	restrictedCode, err := windows.CreateWellKnownSid(windows.WinRestrictedCodeSid)
	if err != nil {
		return 0, err
	}
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return 0, err
	}
	authenticated, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	if err != nil {
		return 0, err
	}
	builtinUsers, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return 0, err
	}
	sids := []windows.SIDAndAttributes{
		{Sid: restrictedCode},
		{Sid: everyone},
		{Sid: authenticated},
		{Sid: builtinUsers},
	}
	var child windows.Token
	// DISABLE_MAX_PRIVILEGE strips the service token's powerful local
	// privileges; the restricting SIDs then deny Guard-only DACLs even though
	// the normal token user SID remains SYSTEM.
	const disableMaxPrivilege = uintptr(0x1)
	ok, _, callErr := createRestrictedTokenProc.Call(
		uintptr(parent), disableMaxPrivilege,
		0, 0, 0, 0,
		uintptr(len(sids)), uintptr(unsafe.Pointer(&sids[0])), uintptr(unsafe.Pointer(&child)),
	)
	runtime.KeepAlive(sids)
	runtime.KeepAlive(restrictedCode)
	runtime.KeepAlive(everyone)
	runtime.KeepAlive(authenticated)
	runtime.KeepAlive(builtinUsers)
	if ok == 0 || child == 0 {
		return 0, fmt.Errorf("create restricted Agent token: %w", callErr)
	}
	isRestricted, err := child.IsRestricted()
	if err != nil || !isRestricted {
		child.Close()
		return 0, errors.New("created Agent token is not restricted")
	}
	return child, nil
}

func startSupervisedChildWithAssignment(
	cmd *exec.Cmd,
	assign func(int) (func(), error),
) (<-chan error, func(), error) {
	if err := cmd.Start(); err != nil {
		return nil, func() {}, err
	}
	cleanup, err := assign(cmd.Process.Pid)
	if err != nil {
		// A child without a kill-on-close Job could survive taskkill /F on the
		// guard and collide with the restarted service's named pipes. Never
		// hand such a child to the supervisor as a healthy instance.
		killErr := cmd.Process.Kill()
		if killErr != nil && !errors.Is(killErr, os.ErrProcessDone) {
			return nil, func() {}, errors.Join(err, fmt.Errorf("terminate unprotected agent: %w", killErr))
		}
		_ = cmd.Wait()
		return nil, func() {}, fmt.Errorf("bind agent to kill-on-close Job: %w", err)
	}
	exited := make(chan error, 1)
	go func() {
		exited <- cmd.Wait()
	}()
	return exited, cleanup, nil
}

func assignKillOnCloseJob(pid int) (func(), error) {
	if pid <= 0 {
		return nil, errors.New("invalid child PID")
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("CreateJobObject: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("SetInformationJobObject: %w", err)
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("OpenProcess for Job assignment: %w", err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return nil, fmt.Errorf("AssignProcessToJobObject: %w", err)
	}
	return func() {
		_ = windows.CloseHandle(job)
	}, nil
}
