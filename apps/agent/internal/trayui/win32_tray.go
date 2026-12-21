//go:build windows

package trayui

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"sentinel-inspect/agent/internal/ipc"
)

const (
	wmDestroy          = 0x0002
	wmPaint            = 0x000F
	wmClose            = 0x0010
	wmEndSession       = 0x0016
	wmSetFont          = 0x0030
	wmCommand          = 0x0111
	wmTimer            = 0x0113
	wmCtlColorStatic   = 0x0138
	wmApp              = 0x8000
	wmTray             = wmApp + 1
	wmResult           = wmApp + 2
	wmStatus           = wmApp + 3
	wmLButtonUp        = 0x0202
	wmLButtonDblClk    = 0x0203
	wmRButtonUp        = 0x0205
	emLimitText        = 0x00C5
	emSetCueBanner     = 0x1501
	wsOverlapped       = 0x00000000
	wsCaption          = 0x00C00000
	wsSysMenu          = 0x00080000
	wsMinimizeBox      = 0x00020000
	wsDialogFrame      = wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsBorder           = 0x00800000
	wsTabStop          = 0x00010000
	wsExClientEdge     = 0x00000200
	esPassword         = 0x0020
	esAutoHScroll      = 0x0080
	esNumber           = 0x2000
	bsPushButton       = 0x00000000
	bsDefPushButton    = 0x00000001
	nimAdd             = 0
	nimDelete          = 2
	nifMessage         = 1
	nifIcon            = 2
	nifTip             = 4
	swHide             = 0
	swShow             = 5
	smCxScreen         = 0
	smCyScreen         = 1
	bkModeTransparent  = 1
	dtLeft             = 0x00000000
	dtSingleLine       = 0x00000020
	dtVCenter          = 0x00000004
	dtEndEllipsis      = 0x00008000
	idcArrow           = 32512
	idiApplication     = 32512
	fwNormal           = 400
	fwSemiBold         = 600
	fwBold             = 700
	defaultCharset     = 1
	cleartypeQuality   = 5
	buttonOnline       = 101
	buttonChallenge    = 102
	buttonOffline      = 103
	buttonRefresh      = 104
	timerStatusRefresh = 201
)

var (
	user32              = windows.NewLazySystemDLL("user32.dll")
	shell32             = windows.NewLazySystemDLL("shell32.dll")
	kernel32            = windows.NewLazySystemDLL("kernel32.dll")
	gdi32               = windows.NewLazySystemDLL("gdi32.dll")
	registerClass       = user32.NewProc("RegisterClassExW")
	registerWindowMsg   = user32.NewProc("RegisterWindowMessageW")
	createWindow        = user32.NewProc("CreateWindowExW")
	destroyWindow       = user32.NewProc("DestroyWindow")
	defWindowProc       = user32.NewProc("DefWindowProcW")
	getClientRect       = user32.NewProc("GetClientRect")
	adjustWindowRectEx  = user32.NewProc("AdjustWindowRectEx")
	getDpiForWindow     = user32.NewProc("GetDpiForWindow")
	setWindowPos        = user32.NewProc("SetWindowPos")
	showWindow          = user32.NewProc("ShowWindow")
	setForegroundWindow = user32.NewProc("SetForegroundWindow")
	getMessage          = user32.NewProc("GetMessageW")
	translateMessage    = user32.NewProc("TranslateMessage")
	dispatchMessage     = user32.NewProc("DispatchMessageW")
	postThreadMessage   = user32.NewProc("PostThreadMessageW")
	postMessage         = user32.NewProc("PostMessageW")
	postQuitMessage     = user32.NewProc("PostQuitMessage")
	sendMessage         = user32.NewProc("SendMessageW")
	getWindowText       = user32.NewProc("GetWindowTextW")
	setWindowText       = user32.NewProc("SetWindowTextW")
	setFocus            = user32.NewProc("SetFocus")
	loadIcon            = user32.NewProc("LoadIconW")
	loadCursor          = user32.NewProc("LoadCursorW")
	drawIconEx          = user32.NewProc("DrawIconEx")
	getSystemMetrics    = user32.NewProc("GetSystemMetrics")
	beginPaint          = user32.NewProc("BeginPaint")
	endPaint            = user32.NewProc("EndPaint")
	fillRect            = user32.NewProc("FillRect")
	frameRect           = user32.NewProc("FrameRect")
	drawText            = user32.NewProc("DrawTextW")
	invalidateRect      = user32.NewProc("InvalidateRect")
	setTimer            = user32.NewProc("SetTimer")
	killTimer           = user32.NewProc("KillTimer")
	shellNotifyIcon     = shell32.NewProc("Shell_NotifyIconW")
	getThreadID         = kernel32.NewProc("GetCurrentThreadId")
	getModuleHandle     = kernel32.NewProc("GetModuleHandleW")
	createFont          = gdi32.NewProc("CreateFontW")
	createSolidBrush    = gdi32.NewProc("CreateSolidBrush")
	selectObject        = gdi32.NewProc("SelectObject")
	deleteObject        = gdi32.NewProc("DeleteObject")
	setTextColor        = gdi32.NewProc("SetTextColor")
	setBkMode           = gdi32.NewProc("SetBkMode")
)

type wndClassEx struct {
	Size, Style                        uint32
	Proc                               uintptr
	ClassExtra, WindowExtra            int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	IconSmall                          uintptr
}
type point struct{ X, Y int32 }
type rect struct{ Left, Top, Right, Bottom int32 }
type paintStruct struct {
	Hdc       uintptr
	Erase     int32
	PaintRect rect
	Restore   int32
	IncUpdate int32
	Reserved  [32]byte
}
type message struct {
	Hwnd           uintptr
	Message        uint32
	_              uint32
	WParam, LParam uintptr
	Time           uint32
	Pt             point
	Private        uint32
}
type notifyIconData struct {
	Size                uint32
	Hwnd                uintptr
	ID, Flags, Callback uint32
	Icon                uintptr
	Tip                 [128]uint16
	State, StateMask    uint32
	Info                [256]uint16
	Timeout             uint32
	InfoTitle           [64]uint16
	InfoFlags           uint32
	Guid                [16]byte
	BalloonIcon         uintptr
}

func rgb(r, g, b uint32) uintptr {
	return uintptr(r | (g << 8) | (b << 16))
}

type uiState struct {
	mu              sync.Mutex
	address         string
	window          uintptr
	edit            uintptr
	statusFeedback  uintptr
	valAgent        uintptr
	valConn         uintptr
	valGuard        uintptr
	valGrant        uintptr
	valVersion      uintptr
	headerIcon      uintptr
	fontTitle       uintptr
	fontSubtitle    uintptr
	fontSection     uintptr
	fontBody        uintptr
	fontSmall       uintptr
	brushBg         uintptr
	brushCard       uintptr
	brushHeader     uintptr
	brushBorder     uintptr
	brushAccent     uintptr
	brushFooter     uintptr
	icon            notifyIconData
	trayAdded       bool
	taskbarCreated  uint32
	dpi             int32
	agentID         string
	challenge       string
	lastResponse    ipc.Response
	lastError       error
	lastStatus      ipc.Response
	lastStatusError error
	statusKnown     bool
	feedbackTone    int // 0=normal, 1=success, 2=error
}

var current *uiState

func u16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
func child(exStyle uint32, class, text string, x, y, w, h int32, parent uintptr, id uintptr, style uint32, font uintptr) uintptr {
	r, _, _ := createWindow.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(u16(class))),
		uintptr(unsafe.Pointer(u16(text))),
		uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		parent, id, 0, 0,
	)
	if r != 0 && font != 0 {
		sendMessage.Call(r, wmSetFont, font, 1)
	}
	return r
}
func setText(hwnd uintptr, value string) {
	if hwnd != 0 {
		setWindowText.Call(hwnd, uintptr(unsafe.Pointer(u16(value))))
	}
}
func makeFont(height int32, weight int32, face string) uintptr {
	f, _, _ := createFont.Call(
		uintptr(uint32(height)), 0, 0, 0, uintptr(weight),
		0, 0, 0, defaultCharset, 0, 0, cleartypeQuality, 0,
		uintptr(unsafe.Pointer(u16(face))),
	)
	return f
}

func (s *uiState) refreshStatus() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		resp, err := ipc.Exchange(ctx, s.address, ipc.Request{Action: "status"})
		s.mu.Lock()
		s.lastStatus = resp
		s.lastStatusError = err
		s.statusKnown = true
		if err == nil && resp.OK && resp.AgentID != "" {
			s.agentID = resp.AgentID
		}
		hwnd := s.window
		s.mu.Unlock()
		if hwnd != 0 {
			postMessage.Call(hwnd, wmStatus, 0, 0)
		}
	}()
}

func (s *uiState) applyStatus() {
	s.mu.Lock()
	resp, err := s.lastStatus, s.lastStatusError
	s.mu.Unlock()
	if err != nil || !resp.OK {
		host, _ := os.Hostname()
		if host == "" {
			host = "本机 Windows 终端"
		}
		setText(s.valAgent, host+"（等待检查服务就绪）")
		setText(s.valConn, "未连接本地检查服务（请确认 SentinelGuard 已启动）")
		setText(s.valGuard, "待检测 · 本地命名管道未响应")
		setText(s.valGrant, "常规受保护模式")
		setText(s.valVersion, "v1.0.0（只读合规引擎）")
		return
	}
	identity := resp.AgentID
	if resp.Hostname != "" {
		identity = fmt.Sprintf("%s  (%s)", resp.AgentID, resp.Hostname)
	}
	setText(s.valAgent, identity)
	if resp.Connected {
		setText(s.valConn, "在线受控 · 已通过 TLS 证书钉扎连接管理平台")
	} else {
		setText(s.valConn, "离线受控 · 管理平台暂不可达（支持离线挑战码退出）")
	}
	if resp.GuardAlive {
		setText(s.valGuard, "运行正常 · SentinelGuard 进程守护已激活")
	} else {
		setText(s.valGuard, "异常 · 守护心跳中断")
	}
	if resp.ProtectionState == "exit_authorized" {
		setText(s.valGrant, "已获得管理员授权，正在安全退出")
	} else if resp.GrantActive {
		setText(s.valGrant, "管理员已下发在线退出许可（请输入 8 位验证码）")
	} else {
		setText(s.valGrant, "受保护运行中 · 未授权禁止强行终止")
	}
	ver := resp.Version
	if ver == "" {
		ver = "1.0.0"
	}
	setText(s.valVersion, fmt.Sprintf("v%s  ·  本地管道安全隔离（仅白名单只读检查）", ver))
}

func (s *uiState) submit(action string) {
	var request ipc.Request
	switch action {
	case "challenge":
		request = ipc.Request{Action: "challenge", Mode: "offline_challenge"}
	case "online", "offline":
		var raw [16]uint16
		getWindowText.Call(s.edit, uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)))
		code := windows.UTF16ToString(raw[:])
		clear(raw[:])
		request = ipc.Request{Action: "exit", Mode: "online", Code: code}
		if action == "offline" {
			s.mu.Lock()
			challenge := s.challenge
			s.mu.Unlock()
			request.Mode = "offline_challenge"
			request.Challenge = challenge
		}
	default:
		return
	}
	if err := request.Validate(); err != nil {
		s.feedbackTone = 2
		setText(s.statusFeedback, "输入校验未通过："+err.Error())
		invalidateRect.Call(s.statusFeedback, 0, 1)
		return
	}
	s.feedbackTone = 0
	setText(s.statusFeedback, "正在通过本地安全管道向检查服务提交验证…")
	invalidateRect.Call(s.statusFeedback, 0, 1)
	go func() {
		timeout := 15 * time.Second
		if request.Action == "exit" && request.Mode == "online" {
			// The agent may wait 30s for the manager's online ExitPermit.
			timeout = 40 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		response, err := ipc.Exchange(ctx, s.address, request)
		s.mu.Lock()
		s.lastResponse = response
		s.lastError = err
		hwnd := s.window
		s.mu.Unlock()
		if hwnd != 0 {
			postMessage.Call(hwnd, wmResult, 0, 0)
		}
	}()
}

func (s *uiState) showResult() {
	s.mu.Lock()
	response, err := s.lastResponse, s.lastError
	s.mu.Unlock()
	if err != nil {
		s.feedbackTone = 2
		setText(s.statusFeedback, "本地检查服务不可用："+err.Error())
		invalidateRect.Call(s.statusFeedback, 0, 1)
		return
	}
	if !response.OK {
		s.feedbackTone = 2
		status := "验证未通过：" + response.Error
		if response.AttemptsKnown {
			status += fmt.Sprintf("（剩余 %d 次机会）", response.AttemptsRemaining)
		}
		setText(s.statusFeedback, status)
		invalidateRect.Call(s.statusFeedback, 0, 1)
		return
	}
	if response.Challenge != "" {
		s.mu.Lock()
		s.agentID = response.AgentID
		s.challenge = response.Challenge
		agentID, challenge := s.agentID, s.challenge
		s.mu.Unlock()
		s.feedbackTone = 1
		setText(s.statusFeedback, "离线挑战码已生成：Agent="+agentID+"  挑战码="+challenge+"（请报备管理员换取 8 位码）")
		invalidateRect.Call(s.statusFeedback, 0, 1)
		return
	}
	s.mu.Lock()
	s.challenge = ""
	s.mu.Unlock()
	s.feedbackTone = 1
	setText(s.statusFeedback, "退出已获得管理员授权，灵镜探针与守护服务正在安全停止。")
	setText(s.edit, "")
	invalidateRect.Call(s.statusFeedback, 0, 1)
	s.refreshStatus()
}

func (s *uiState) px(logical int32) int32 {
	if s.dpi <= 0 {
		return logical
	}
	return (logical*s.dpi + 48) / 96
}

func (s *uiState) tryAddTrayIcon() {
	if s.trayAdded {
		return
	}
	if ok, _, _ := shellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&s.icon))); ok != 0 {
		s.trayAdded = true
	}
}

func (s *uiState) paint(hwnd uintptr) {
	var ps paintStruct
	hdc, _, _ := beginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	defer endPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))

	var cr rect
	getClientRect.Call(hwnd, uintptr(unsafe.Pointer(&cr)))
	cw := cr.Right
	ch := cr.Bottom
	if cw < s.px(562) {
		cw = s.px(562)
	}
	if ch < s.px(442) {
		ch = s.px(442)
	}

	// Window background
	bg := rect{0, 0, cw, ch}
	fillRect.Call(hdc, uintptr(unsafe.Pointer(&bg)), s.brushBg)

	// Top enterprise navy header
	header := rect{0, 0, cw, s.px(78)}
	fillRect.Call(hdc, uintptr(unsafe.Pointer(&header)), s.brushHeader)
	accent := rect{0, s.px(75), cw, s.px(78)}
	fillRect.Call(hdc, uintptr(unsafe.Pointer(&accent)), s.brushAccent)

	if s.headerIcon != 0 {
		ico := uintptr(s.px(38))
		drawIconEx.Call(hdc, uintptr(s.px(22)), uintptr(s.px(19)), s.headerIcon, ico, ico, 0, 0, 3)
	}

	setBkMode.Call(hdc, bkModeTransparent)
	oldFont, _, _ := selectObject.Call(hdc, s.fontTitle)
	setTextColor.Call(hdc, rgb(255, 255, 255))
	titleRect := rect{s.px(72), s.px(16), cw - s.px(16), s.px(44)}
	title := u16("灵镜探针 · 终端合规检查客户端")
	drawText.Call(hdc, uintptr(unsafe.Pointer(title)), ^uintptr(0), uintptr(unsafe.Pointer(&titleRect)), dtLeft|dtSingleLine|dtVCenter|dtEndEllipsis)

	selectObject.Call(hdc, s.fontSubtitle)
	setTextColor.Call(hdc, rgb(186, 214, 247))
	subRect := rect{s.px(72), s.px(44), cw - s.px(16), s.px(66)}
	sub := u16("企业内网只读合规检查 · 进程受控守护 · 授权退出验证控制台")
	drawText.Call(hdc, uintptr(unsafe.Pointer(sub)), ^uintptr(0), uintptr(unsafe.Pointer(&subRect)), dtLeft|dtSingleLine|dtVCenter|dtEndEllipsis)

	// Card 1: Running status panel
	card1 := rect{s.px(18), s.px(92), cw - s.px(18), s.px(248)}
	fillRect.Call(hdc, uintptr(unsafe.Pointer(&card1)), s.brushCard)
	frameRect.Call(hdc, uintptr(unsafe.Pointer(&card1)), s.brushBorder)

	selectObject.Call(hdc, s.fontSection)
	setTextColor.Call(hdc, rgb(15, 41, 74))
	sec1 := rect{s.px(32), s.px(100), s.px(380), s.px(122)}
	sec1Text := u16("终端运行与守护状态")
	drawText.Call(hdc, uintptr(unsafe.Pointer(sec1Text)), ^uintptr(0), uintptr(unsafe.Pointer(&sec1)), dtLeft|dtSingleLine|dtVCenter)

	// Card 2: Authorized exit panel
	card2 := rect{s.px(18), s.px(260), cw - s.px(18), s.px(396)}
	fillRect.Call(hdc, uintptr(unsafe.Pointer(&card2)), s.brushCard)
	frameRect.Call(hdc, uintptr(unsafe.Pointer(&card2)), s.brushBorder)

	sec2 := rect{s.px(32), s.px(268), cw - s.px(32), s.px(290)}
	sec2Text := u16("管理员授权退出验证（在线 8 位码 / 离线挑战应答）")
	drawText.Call(hdc, uintptr(unsafe.Pointer(sec2Text)), ^uintptr(0), uintptr(unsafe.Pointer(&sec2)), dtLeft|dtSingleLine|dtVCenter)

	// Footer strip
	footer := rect{0, ch - s.px(34), cw, ch}
	fillRect.Call(hdc, uintptr(unsafe.Pointer(&footer)), s.brushFooter)
	selectObject.Call(hdc, s.fontSmall)
	setTextColor.Call(hdc, rgb(71, 85, 105))
	footRect := rect{s.px(20), ch - s.px(29), cw - s.px(16), ch - s.px(7)}
	footText := u16("安全声明：本程序仅执行白名单只读合规检查，禁止远程任意命令执行；关闭窗口将最小化至托盘。")
	drawText.Call(hdc, uintptr(unsafe.Pointer(footText)), ^uintptr(0), uintptr(unsafe.Pointer(&footRect)), dtLeft|dtSingleLine|dtVCenter|dtEndEllipsis)

	selectObject.Call(hdc, oldFont)
}

func windowProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	s := current
	if s == nil {
		r, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
		return r
	}
	if s.taskbarCreated != 0 && msg == s.taskbarCreated {
		s.trayAdded = false
		s.tryAddTrayIcon()
		return 0
	}
	switch msg {
	case wmPaint:
		s.paint(hwnd)
		return 0
	case wmCtlColorStatic:
		hdc := wparam
		ctrl := lparam
		setBkMode.Call(hdc, bkModeTransparent)
		if ctrl == s.statusFeedback {
			switch s.feedbackTone {
			case 1:
				setTextColor.Call(hdc, rgb(4, 120, 87))
			case 2:
				setTextColor.Call(hdc, rgb(190, 18, 60))
			default:
				setTextColor.Call(hdc, rgb(51, 65, 85))
			}
		} else if ctrl == s.valAgent || ctrl == s.valConn || ctrl == s.valGuard || ctrl == s.valGrant || ctrl == s.valVersion {
			setTextColor.Call(hdc, rgb(15, 23, 42))
		} else {
			setTextColor.Call(hdc, rgb(71, 85, 105))
		}
		return s.brushCard
	case wmClose:
		if s.trayAdded {
			showWindow.Call(hwnd, swHide)
		} else {
			destroyWindow.Call(hwnd)
		}
		return 0
	case wmEndSession:
		return 0 // Real OS shutdown is not treated as an exit-code attempt.
	case wmTimer:
		if wparam == timerStatusRefresh {
			if !s.trayAdded {
				s.tryAddTrayIcon()
			}
			s.refreshStatus()
		}
		return 0
	case wmTray:
		if lparam == wmLButtonUp || lparam == wmLButtonDblClk || lparam == wmRButtonUp {
			s.refreshStatus()
			showWindow.Call(hwnd, swShow)
			setForegroundWindow.Call(hwnd)
			setFocus.Call(s.edit)
		}
		return 0
	case wmCommand:
		switch wparam & 0xffff {
		case buttonOnline:
			s.submit("online")
		case buttonChallenge:
			s.submit("challenge")
		case buttonOffline:
			s.submit("offline")
		case buttonRefresh:
			s.refreshStatus()
		}
		return 0
	case wmResult:
		s.showResult()
		return 0
	case wmStatus:
		s.applyStatus()
		return 0
	case wmDestroy:
		killTimer.Call(hwnd, timerStatusRefresh)
		if s.trayAdded {
			shellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&s.icon)))
			s.trayAdded = false
		}
		for _, handle := range []uintptr{s.fontTitle, s.fontSubtitle, s.fontSection, s.fontBody, s.fontSmall, s.brushBg, s.brushCard, s.brushHeader, s.brushBorder, s.brushAccent, s.brushFooter} {
			if handle != 0 {
				deleteObject.Call(handle)
			}
		}
		postQuitMessage.Call(0)
		return 0
	}
	r, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
	return r
}

// Run must execute in the interactive user's desktop session, never Session 0.
// The top-level window is hidden to the tray when closed; OS shutdown remains
// available and the service owns all exit-authorization decisions.
func Run(ctx context.Context, address string) error {
	return RunWithOptions(ctx, address, false)
}

// RunWithOptions runs the Windows system tray and optionally displays the main
// status & authorized-exit console window immediately.
func RunWithOptions(ctx context.Context, address string, showImmediately bool) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	instance, _, _ := getModuleHandle.Call(0)
	appIcon, _, _ := loadIcon.Call(instance, 1)
	if appIcon == 0 {
		appIcon, _, _ = loadIcon.Call(0, idiApplication)
	}
	cursor, _, _ := loadCursor.Call(0, idcArrow)
	bgBrush, _, _ := createSolidBrush.Call(rgb(241, 245, 249))

	class := u16("SentinelAgentExitWindow")
	cl := wndClassEx{
		Size:       uint32(unsafe.Sizeof(wndClassEx{})),
		Proc:       windows.NewCallback(windowProc),
		Instance:   instance,
		Icon:       appIcon,
		IconSmall:  appIcon,
		Cursor:     cursor,
		Background: bgBrush,
		ClassName:  class,
	}
	if atom, _, err := registerClass.Call(uintptr(unsafe.Pointer(&cl))); atom == 0 {
		deleteObject.Call(bgBrush)
		return fmt.Errorf("register tray window: %w", err)
	}

	window, _, err := createWindow.Call(
		0,
		uintptr(unsafe.Pointer(class)),
		uintptr(unsafe.Pointer(u16("灵镜探针 · 终端合规检查客户端"))),
		wsDialogFrame,
		180, 140, 580, 480,
		0, 0, instance, 0,
	)
	if window == 0 {
		deleteObject.Call(bgBrush)
		return fmt.Errorf("create tray window: %w", err)
	}

	dpi := int32(96)
	if getDpiForWindow.Find() == nil {
		if d, _, _ := getDpiForWindow.Call(window); d >= 96 && d <= 384 {
			dpi = int32(d)
		}
	}
	scale := func(v int32) int32 { return (v*dpi + 48) / 96 }
	adj := rect{0, 0, scale(562), scale(442)}
	adjustWindowRectEx.Call(uintptr(unsafe.Pointer(&adj)), wsDialogFrame, 0, 0)
	winW := adj.Right - adj.Left
	winH := adj.Bottom - adj.Top
	screenW, _, _ := getSystemMetrics.Call(smCxScreen)
	screenH, _, _ := getSystemMetrics.Call(smCyScreen)
	posX := int32(120)
	posY := int32(90)
	if int32(screenW) > winW {
		posX = (int32(screenW) - winW) / 2
	}
	if int32(screenH) > winH {
		posY = (int32(screenH) - winH) / 2
	}
	setWindowPos.Call(window, 0, uintptr(posX), uintptr(posY), uintptr(winW), uintptr(winH), 0x0004) // SWP_NOZORDER

	cardBrush, _, _ := createSolidBrush.Call(rgb(255, 255, 255))
	headerBrush, _, _ := createSolidBrush.Call(rgb(15, 41, 74))
	borderBrush, _, _ := createSolidBrush.Call(rgb(203, 213, 225))
	accentBrush, _, _ := createSolidBrush.Call(rgb(22, 93, 255))
	footerBrush, _, _ := createSolidBrush.Call(rgb(226, 232, 240))

	taskbarMsg, _, _ := registerWindowMsg.Call(uintptr(unsafe.Pointer(u16("TaskbarCreated"))))
	s := &uiState{
		address:        address,
		window:         window,
		headerIcon:     appIcon,
		taskbarCreated: uint32(taskbarMsg),
		dpi:            dpi,
		fontTitle:      makeFont(-scale(19), fwBold, "Microsoft YaHei UI"),
		fontSubtitle:   makeFont(-scale(12), fwNormal, "Microsoft YaHei UI"),
		fontSection:    makeFont(-scale(14), fwSemiBold, "Microsoft YaHei UI"),
		fontBody:       makeFont(-scale(13), fwNormal, "Microsoft YaHei UI"),
		fontSmall:      makeFont(-scale(11), fwNormal, "Microsoft YaHei UI"),
		brushBg:        bgBrush,
		brushCard:      cardBrush,
		brushHeader:    headerBrush,
		brushBorder:    borderBrush,
		brushAccent:    accentBrush,
		brushFooter:    footerBrush,
	}
	current = s

	// Status card controls (DPI-scaled)
	child(0, "BUTTON", "刷新状态", scale(448), scale(98), scale(84), scale(24), window, buttonRefresh, wsChild|wsVisible|wsTabStop|bsPushButton, s.fontSmall)

	child(0, "STATIC", "终端标识：", scale(32), scale(130), scale(82), scale(20), window, 0, wsChild|wsVisible, s.fontBody)
	s.valAgent = child(0, "STATIC", "正在查询本地检查服务…", scale(116), scale(130), scale(414), scale(20), window, 0, wsChild|wsVisible, s.fontBody)

	child(0, "STATIC", "连接状态：", scale(32), scale(154), scale(82), scale(20), window, 0, wsChild|wsVisible, s.fontBody)
	s.valConn = child(0, "STATIC", "检测中…", scale(116), scale(154), scale(414), scale(20), window, 0, wsChild|wsVisible, s.fontBody)

	child(0, "STATIC", "进程守护：", scale(32), scale(178), scale(82), scale(20), window, 0, wsChild|wsVisible, s.fontBody)
	s.valGuard = child(0, "STATIC", "检测中…", scale(116), scale(178), scale(414), scale(20), window, 0, wsChild|wsVisible, s.fontBody)

	child(0, "STATIC", "保护模式：", scale(32), scale(202), scale(82), scale(20), window, 0, wsChild|wsVisible, s.fontBody)
	s.valGrant = child(0, "STATIC", "受保护运行中", scale(116), scale(202), scale(414), scale(20), window, 0, wsChild|wsVisible, s.fontBody)

	child(0, "STATIC", "客户端版：", scale(32), scale(224), scale(82), scale(20), window, 0, wsChild|wsVisible, s.fontBody)
	s.valVersion = child(0, "STATIC", "v1.0.0", scale(116), scale(224), scale(414), scale(20), window, 0, wsChild|wsVisible, s.fontBody)

	// Authorized exit card controls (DPI-scaled)
	child(0, "STATIC", "8 位退出码：", scale(32), scale(300), scale(86), scale(24), window, 0, wsChild|wsVisible, s.fontBody)
	s.edit = child(wsExClientEdge, "EDIT", "", scale(118), scale(297), scale(170), scale(26), window, 0, wsChild|wsVisible|wsTabStop|esPassword|esNumber|esAutoHScroll, s.fontBody)
	if s.edit == 0 {
		return fmt.Errorf("create password control failed")
	}
	sendMessage.Call(s.edit, emLimitText, 8, 0)
	sendMessage.Call(s.edit, emSetCueBanner, 1, uintptr(unsafe.Pointer(u16("输入 8 位数字验证码"))))

	child(0, "BUTTON", "在线验证退出", scale(298), scale(296), scale(110), scale(28), window, buttonOnline, wsChild|wsVisible|wsTabStop|bsDefPushButton, s.fontBody)
	child(0, "BUTTON", "获取离线挑战", scale(416), scale(296), scale(114), scale(28), window, buttonChallenge, wsChild|wsVisible|wsTabStop|bsPushButton, s.fontBody)
	child(0, "BUTTON", "离线验证退出", scale(416), scale(330), scale(114), scale(28), window, buttonOffline, wsChild|wsVisible|wsTabStop|bsPushButton, s.fontBody)

	s.statusFeedback = child(0, "STATIC", "提示：正常巡检期间无需手动退出；如需停机维护请先联系管理员审批退出码。", scale(32), scale(334), scale(376), scale(52), window, 0, wsChild|wsVisible, s.fontSmall)
	if s.statusFeedback == 0 {
		return fmt.Errorf("create status label failed")
	}

	s.icon = notifyIconData{
		Size:     uint32(unsafe.Sizeof(notifyIconData{})),
		Hwnd:     window,
		ID:       1,
		Flags:    nifMessage | nifIcon | nifTip,
		Callback: wmTray,
		Icon:     appIcon,
	}
	copy(s.icon.Tip[:], windows.StringToUTF16("灵镜探针 · 终端合规检查客户端"))
	s.tryAddTrayIcon()

	setTimer.Call(window, timerStatusRefresh, 10000, 0)
	s.refreshStatus()
	if showImmediately {
		showWindow.Call(window, swShow)
		setForegroundWindow.Call(window)
	}

	thread, _, _ := getThreadID.Call()
	go func() { <-ctx.Done(); postThreadMessage.Call(thread, 0x0012, 0, 0) }()
	var msg message
	for {
		ret, _, err := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) == -1 {
			return fmt.Errorf("tray message loop: %w", err)
		}
		if ret == 0 {
			break
		}
		translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
	if s.trayAdded {
		shellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&s.icon)))
	}
	return nil
}
