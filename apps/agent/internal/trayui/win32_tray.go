//go:build windows

package trayui

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"sentinel-inspect/agent/internal/ipc"
	"golang.org/x/sys/windows"
)

const (
	wmDestroy          = 0x0002
	wmClose            = 0x0010
	wmEndSession       = 0x0016
	wmCommand          = 0x0111
	wmApp              = 0x8000
	wmTray             = wmApp + 1
	wmResult           = wmApp + 2
	wmLButtonUp        = 0x0202
	wmRButtonUp        = 0x0205
	emLimitText        = 0x00C5
	wsOverlappedWindow = 0x00CF0000
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsBorder           = 0x00800000
	wsTabStop          = 0x00010000
	esPassword         = 0x0020
	esAutoHScroll      = 0x0080
	esNumber           = 0x2000
	bsPushButton       = 0
	nimAdd             = 0
	nimDelete          = 2
	nifMessage         = 1
	nifIcon            = 2
	nifTip             = 4
	swHide             = 0
	swShow             = 5
	buttonOnline       = 101
	buttonChallenge    = 102
	buttonOffline      = 103
)

var user32 = windows.NewLazySystemDLL("user32.dll")
var shell32 = windows.NewLazySystemDLL("shell32.dll")
var kernel32 = windows.NewLazySystemDLL("kernel32.dll")
var registerClass = user32.NewProc("RegisterClassExW")
var createWindow = user32.NewProc("CreateWindowExW")
var defWindowProc = user32.NewProc("DefWindowProcW")
var showWindow = user32.NewProc("ShowWindow")
var setForegroundWindow = user32.NewProc("SetForegroundWindow")
var getMessage = user32.NewProc("GetMessageW")
var translateMessage = user32.NewProc("TranslateMessage")
var dispatchMessage = user32.NewProc("DispatchMessageW")
var postThreadMessage = user32.NewProc("PostThreadMessageW")
var postMessage = user32.NewProc("PostMessageW")
var postQuitMessage = user32.NewProc("PostQuitMessage")
var sendMessage = user32.NewProc("SendMessageW")
var getWindowText = user32.NewProc("GetWindowTextW")
var setWindowText = user32.NewProc("SetWindowTextW")
var setFocus = user32.NewProc("SetFocus")
var shellNotifyIcon = shell32.NewProc("Shell_NotifyIconW")
var loadIcon = user32.NewProc("LoadIconW")
var getThreadID = kernel32.NewProc("GetCurrentThreadId")
var getModuleHandle = kernel32.NewProc("GetModuleHandleW")

type wndClassEx struct {
	Size, Style                        uint32
	Proc                               uintptr
	ClassExtra, WindowExtra            int32
	Instance, Icon, Cursor, Background uintptr
	MenuName, ClassName                *uint16
	IconSmall                          uintptr
}
type point struct{ X, Y int32 }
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

type uiState struct {
	mu                   sync.Mutex
	address              string
	window, edit, status uintptr
	icon                 notifyIconData
	agentID, challenge   string
	lastResponse         ipc.Response
	lastError            error
}

var current *uiState

func u16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
func child(class, text string, x, y, w, h int32, parent uintptr, id uintptr, style uint32) uintptr {
	r, _, _ := createWindow.Call(0, uintptr(unsafe.Pointer(u16(class))), uintptr(unsafe.Pointer(u16(text))), uintptr(style), uintptr(x), uintptr(y), uintptr(w), uintptr(h), parent, id, 0, 0)
	return r
}
func setText(hwnd uintptr, value string) {
	setWindowText.Call(hwnd, uintptr(unsafe.Pointer(u16(value))))
}

func (s *uiState) submit(action string) {
	var request ipc.Request
	switch action {
	case "challenge":
		request = ipc.Request{Action: "challenge", Mode: "offline_challenge"}
	case "online", "offline":
		var raw [16]uint16
		getWindowText.Call(s.edit, uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)))
		request = ipc.Request{Action: "exit", Mode: "online", Code: windows.UTF16ToString(raw[:])}
		if action == "offline" {
			request.Mode = "offline_challenge"
			request.Challenge = s.challenge
		}
	default:
		return
	}
	if err := request.Validate(); err != nil {
		setText(s.status, err.Error())
		return
	}
	setText(s.status, "正在向本地检查端验证…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		response, err := ipc.Exchange(ctx, s.address, request)
		s.mu.Lock()
		s.lastResponse = response
		s.lastError = err
		s.mu.Unlock()
		postMessage.Call(s.window, wmResult, 0, 0)
	}()
}

func (s *uiState) showResult() {
	s.mu.Lock()
	response, err := s.lastResponse, s.lastError
	s.mu.Unlock()
	if err != nil {
		setText(s.status, "本地检查端不可用: "+err.Error())
		return
	}
	if !response.OK {
		status := "未授权: " + response.Error
		if response.AttemptsKnown {
			status += fmt.Sprintf(" (剩余 %d 次)", response.AttemptsRemaining)
		}
		setText(s.status, status)
		return
	}
	if response.Challenge != "" {
		s.agentID = response.AgentID
		s.challenge = response.Challenge
		setText(s.status, "Agent ID: "+s.agentID+"  挑战码: "+s.challenge)
		return
	}
	s.challenge = ""
	setText(s.status, "退出已授权")
	setText(s.edit, "")
}

func windowProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	s := current
	if s == nil {
		r, _, _ := defWindowProc.Call(hwnd, uintptr(msg), wparam, lparam)
		return r
	}
	switch msg {
	case wmClose:
		showWindow.Call(hwnd, swHide)
		return 0
	case wmEndSession:
		return 0 // Real OS shutdown is not treated as an exit-code attempt.
	case wmTray:
		if lparam == wmLButtonUp || lparam == wmRButtonUp {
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
		}
		return 0
	case wmResult:
		s.showResult()
		return 0
	case wmDestroy:
		shellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&s.icon)))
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
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	instance, _, _ := getModuleHandle.Call(0)
	class := u16("SentinelAgentExitWindow")
	cl := wndClassEx{Size: uint32(unsafe.Sizeof(wndClassEx{})), Proc: windows.NewCallback(windowProc), Instance: instance, ClassName: class}
	if atom, _, err := registerClass.Call(uintptr(unsafe.Pointer(&cl))); atom == 0 {
		return fmt.Errorf("register tray window: %w", err)
	}
	window, _, err := createWindow.Call(1, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(u16("SentinelInspect：授权退出"))), wsOverlappedWindow, 200, 200, 460, 220, 0, 0, instance, 0)
	if window == 0 {
		return fmt.Errorf("create tray window: %w", err)
	}
	s := &uiState{address: address, window: window}
	current = s
	s.status = child("STATIC", "请输入 8 位退出码", 16, 20, 410, 24, window, 0, wsChild|wsVisible)
	s.edit = child("EDIT", "", 16, 52, 220, 28, window, 0, wsChild|wsVisible|wsBorder|wsTabStop|esPassword|esNumber|esAutoHScroll)
	if s.status == 0 || s.edit == 0 {
		return fmt.Errorf("create password controls failed")
	}
	sendMessage.Call(s.edit, emLimitText, 8, 0)
	child("BUTTON", "在线验证", 16, 100, 125, 32, window, buttonOnline, wsChild|wsVisible|bsPushButton)
	child("BUTTON", "获取离线挑战", 153, 100, 125, 32, window, buttonChallenge, wsChild|wsVisible|bsPushButton)
	child("BUTTON", "离线验证", 290, 100, 125, 32, window, buttonOffline, wsChild|wsVisible|bsPushButton)
	icon, _, _ := loadIcon.Call(0, 32512)
	s.icon = notifyIconData{Size: uint32(unsafe.Sizeof(notifyIconData{})), Hwnd: window, ID: 1, Flags: nifMessage | nifIcon | nifTip, Callback: wmTray, Icon: icon}
	copy(s.icon.Tip[:], windows.StringToUTF16("SentinelInspect：授权退出"))
	if ok, _, err := shellNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&s.icon))); ok == 0 {
		return fmt.Errorf("add tray icon: %w", err)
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
	shellNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&s.icon)))
	return nil
}
