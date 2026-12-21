package guard

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// KillerEvidence records only independently established termination evidence.
// A process still running after the child exited is not proof that it sent the
// signal, even if its command line mentions sentinel-agent.
type KillerEvidence struct {
	App    string
	Pid    int
	Reason string
}

var knownKillers = map[string]struct {
	label    string
	priority int
}{
	// Standard OS process and service administration tools only. These labels are
	// for independently attributed events; process enumeration is not attribution.
	"taskmgr.exe":    {label: "任务管理器 (Taskmgr.exe)", priority: 100},
	"taskkill.exe":   {label: "命令行强杀工具 (taskkill.exe)", priority: 100},
	"sc.exe":         {label: "系统服务管理 (sc.exe)", priority: 95},
	"net.exe":        {label: "系统服务管理 (net.exe)", priority: 90},
	"mmc.exe":        {label: "系统管理控制台 (mmc.exe)", priority: 86},
	"wmic.exe":       {label: "系统管理工具 (wmic.exe)", priority: 88},
	"powershell.exe": {label: "PowerShell 终端 (powershell.exe)", priority: 72},
	"pwsh.exe":       {label: "PowerShell 终端 (pwsh.exe)", priority: 72},
	"cmd.exe":        {label: "命令提示符 (cmd.exe)", priority: 64},
	// Linux / KylinOS process managers and CLI killers
	"kill":                 {label: "命令行强杀工具 (kill)", priority: 100},
	"pkill":                {label: "命令行强杀工具 (pkill)", priority: 100},
	"killall":              {label: "命令行强杀工具 (killall)", priority: 100},
	"systemctl":            {label: "系统服务管理 (systemctl)", priority: 96},
	"service":              {label: "系统服务管理 (service)", priority: 94},
	"ukui-system-monitor":  {label: "银河麒麟系统监视器 (ukui-system-monitor)", priority: 96},
	"gnome-system-monitor": {label: "系统监视器 (gnome-system-monitor)", priority: 95},
	"mate-system-monitor":  {label: "系统监视器 (mate-system-monitor)", priority: 95},
	"plasma-systemmonitor": {label: "系统监视器 (plasma-systemmonitor)", priority: 95},
	"ksysguard":            {label: "系统监视器 (ksysguard)", priority: 95},
	"xfce4-taskmanager":    {label: "任务管理器 (xfce4-taskmanager)", priority: 95},
	"htop":                 {label: "终端进程管理 (htop)", priority: 92},
	"btop":                 {label: "终端进程管理 (btop)", priority: 92},
	"top":                  {label: "终端进程管理 (top)", priority: 86},
}

func classifyKillerProcess(name, cmdline string, targetPid int) (string, int) {
	base := strings.TrimSpace(filepath.Base(name))
	if base == "" {
		return "", 0
	}
	lower := strings.ToLower(base)
	if strings.HasPrefix(lower, "sentinel-") {
		return "", 0
	}
	lowerCmd := strings.ToLower(cmdline)
	mentionsTarget := false
	if targetPid > 0 && strings.Contains(lowerCmd, strconv.Itoa(targetPid)) {
		mentionsTarget = true
	}
	if strings.Contains(lowerCmd, "sentinel-agent") || strings.Contains(lowerCmd, "sentinel-guard") {
		mentionsTarget = true
	}
	if entry, ok := knownKillers[lower]; ok {
		prio := entry.priority
		if mentionsTarget {
			prio += 20
		} else if strings.Contains(lowerCmd, "stop-process") || strings.Contains(lowerCmd, "taskkill") || strings.Contains(lowerCmd, "kill ") {
			prio += 15
		}
		return entry.label, prio
	}
	return "", 0
}

func formatSignalLabel(signalOrAction string) string {
	switch signalOrAction {
	case "signal_killed":
		return "强杀信号 SIGKILL"
	case "signal_terminated":
		return "终止信号 SIGTERM"
	case "signal_interrupt":
		return "中断信号 SIGINT"
	case "exit_code_0_without_permit":
		return "未获退出许可"
	case "exit_code_1":
		return "进程被强制结束"
	case "exit_code_-1073741510", "exit_code_3221225786":
		return "控制台强制关闭"
	case "":
		return "未知原因"
	default:
		return signalOrAction
	}
}

func formatOfflineReason(signalOrAction, killerApp string, killerPid int) string {
	if killerApp != "" {
		if killerPid > 0 {
			return fmt.Sprintf("被「%s」(PID %d) 终止", killerApp, killerPid)
		}
		return fmt.Sprintf("被「%s」终止", killerApp)
	}
	return fmt.Sprintf("客户端进程异常终止（%s；执行方未核实）", formatSignalLabel(signalOrAction))
}
