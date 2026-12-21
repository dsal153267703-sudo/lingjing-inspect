//go:build linux

package trayui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
	"sentinel-inspect/agent/internal/ipc"
)

const sniInterface = "org.kde.StatusNotifierItem"
const sniPath = dbus.ObjectPath("/StatusNotifierItem")

// The form is exclusively loopback-bound. A one-time unpredictable CSRF token,
// Origin check and no-store/CSP headers prevent a web page on another origin
// from submitting the local operator's password on their behalf.
const page = `<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>灵镜探针授权退出</title><body><h1>灵镜探针授权退出</h1><p>{{.Status}}</p><p>Agent ID: {{.AgentID}}　离线挑战码: {{.Challenge}}</p><form method="post" action="/submit"><input type="hidden" name="csrf" value="{{.Token}}"><label>8 位数字码<input name="code" type="password" inputmode="numeric" minlength="8" maxlength="8" pattern="[0-9]{8}" autocomplete="off"></label><input type="hidden" name="challenge" value="{{.Challenge}}"><button name="action" value="online">验证在线退出</button><button name="action" value="offline">验证离线退出</button><button name="action" value="challenge" formnovalidate>生成离线挑战码</button></form></body></html>`

var exitPageTemplate = template.Must(template.New("exit").Parse(page))

type sniItem struct{ activate func() }

func (s *sniItem) Activate(_, _ int32) *dbus.Error          { go s.activate(); return nil }
func (s *sniItem) SecondaryActivate(_, _ int32) *dbus.Error { go s.activate(); return nil }
func (s *sniItem) ContextMenu(_, _ int32) *dbus.Error       { go s.activate(); return nil }
func (s *sniItem) Scroll(_ int32, _ string) *dbus.Error     { return nil }

type dialog struct {
	address   string
	mu        sync.Mutex
	token     string
	agentID   string
	challenge string
	status    string
	server    *http.Server
	listener  net.Listener
}

func randomToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (d *dialog) render(w http.ResponseWriter) {
	d.mu.Lock()
	view := struct{ Token, AgentID, Challenge, Status string }{d.token, d.agentID, d.challenge, d.status}
	d.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	_ = exitPageTemplate.Execute(w, view)
}

func (d *dialog) handleSubmit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	expectedOrigin := "http://" + d.listener.Addr().String()
	if r.Header.Get("Origin") != expectedOrigin || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		http.Error(w, "request origin denied", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "form too large", http.StatusRequestEntityTooLarge)
		return
	}
	d.mu.Lock()
	provided := r.PostForm.Get("csrf")
	if len(provided) != len(d.token) || subtle.ConstantTimeCompare([]byte(provided), []byte(d.token)) != 1 {
		d.mu.Unlock()
		http.Error(w, "invalid or used token", http.StatusForbidden)
		return
	}
	currentChallenge := d.challenge
	action := r.PostForm.Get("action")
	request := ipc.Request{Action: "exit", Mode: "online", Code: r.PostForm.Get("code")}
	switch action {
	case "challenge":
		request = ipc.Request{Action: "challenge", Mode: "offline_challenge"}
	case "offline":
		request.Mode = "offline_challenge"
		request.Challenge = r.PostForm.Get("challenge")
		if request.Challenge != currentChallenge || currentChallenge == "" {
			d.mu.Unlock()
			http.Error(w, "offline challenge mismatch", http.StatusForbidden)
			return
		}
	case "online":
	default:
		d.mu.Unlock()
		http.Error(w, "unsupported action", http.StatusBadRequest)
		return
	}
	newToken, err := randomToken()
	if err != nil {
		d.mu.Unlock()
		http.Error(w, "randomness unavailable", http.StatusInternalServerError)
		return
	}
	d.token = newToken
	d.mu.Unlock()
	timeout := 15 * time.Second
	if request.Action == "exit" && request.Mode == "online" {
		// Leave room for the agent's 30s manager verification wait.
		timeout = 40 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	response, err := ipc.Exchange(ctx, d.address, request)
	d.mu.Lock()
	if err != nil {
		d.status = "Local agent unavailable: " + err.Error()
	} else if !response.OK {
		d.status = "未授权: " + response.Error
		if response.AttemptsKnown {
			d.status += fmt.Sprintf("；剩余尝试次数 %d", response.AttemptsRemaining)
		}
	} else if request.Action == "challenge" {
		d.agentID = response.AgentID
		d.challenge = response.Challenge
		d.status = "请向管理员报备挑战码，获取 8 位离线退出码"
	} else {
		d.challenge = ""
		d.status = "退出已授权"
	}
	d.mu.Unlock()
	d.render(w)
}

func (d *dialog) start(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	tok, err := randomToken()
	if err != nil {
		_ = ln.Close()
		return "", err
	}
	d.listener = ln
	d.token = tok
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		d.render(w)
	})
	mux.HandleFunc("/submit", d.handleSubmit)
	d.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	go func() { _ = d.server.Serve(ln) }()
	go func() {
		<-ctx.Done()
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.server.Shutdown(closeCtx)
	}()
	return "http://" + ln.Addr().String() + "/", nil
}

func openBrowser(url string) error {
	// A fixed executable and one URL argument: no shell or arbitrary command.
	if path, err := exec.LookPath("xdg-open"); err == nil {
		cmd := exec.Command(path, url)
		if err := cmd.Start(); err != nil {
			return err
		}
		go func() { _ = cmd.Wait() }()
		return nil
	}
	return errors.New("xdg-open unavailable; open the local URL manually")
}

func nativePasswordFallback(ctx context.Context, address string) error {
	var path string
	var passwordArgs, choiceArgs []string
	var showChallenge func(string) []string
	if found, err := exec.LookPath("zenity"); err == nil {
		path = found
		passwordArgs = []string{"--password", "--title=灵镜探针：授权退出"}
		choiceArgs = []string{"--list", "--title=灵镜探针：退出方式", "--column=模式", "在线验证", "离线应急退出"}
		showChallenge = func(message string) []string { return []string{"--info", "--text=" + message} }
	} else if found, err := exec.LookPath("kdialog"); err == nil {
		path = found
		passwordArgs = []string{"--password", "请输入 8 位动态密码"}
		choiceArgs = []string{"--menu", "选择退出方式", "online", "在线验证", "offline", "离线应急退出"}
		showChallenge = func(message string) []string { return []string{"--msgbox", message} }
	} else {
		return errors.New("no browser, zenity or kdialog password prompt is available")
	}
	choice, err := exec.CommandContext(ctx, path, choiceArgs...).Output()
	if err != nil {
		return err
	}
	mode := "online"
	selected := strings.TrimSpace(string(choice))
	if selected == "离线应急退出" || selected == "offline" {
		mode = "offline_challenge"
	} else if selected != "在线验证" && selected != "online" {
		return errors.New("invalid exit mode selection")
	}
	challenge := ""
	if mode == "offline_challenge" {
		result, err := ipc.Exchange(ctx, address, ipc.Request{Action: "challenge", Mode: mode})
		if err != nil {
			return err
		}
		if !result.OK {
			return errors.New(result.Error)
		}
		challenge = result.Challenge
		message := "Agent ID: " + result.AgentID + "\n离线挑战码: " + challenge + "\n请向管理员报备并取得 8 位离线退出码"
		if err := exec.CommandContext(ctx, path, showChallenge(message)...).Run(); err != nil {
			return err
		}
	}
	output, err := exec.CommandContext(ctx, path, passwordArgs...).Output()
	if err != nil {
		return err
	}
	request := ipc.Request{Action: "exit", Mode: mode, Code: strings.TrimSpace(string(output)), Challenge: challenge}
	if err := request.Validate(); err != nil {
		return err
	}
	result, err := ipc.Exchange(ctx, address, request)
	if err != nil {
		return err
	}
	if !result.OK {
		if result.AttemptsKnown {
			return fmt.Errorf("exit denied: %s (remaining attempts: %d)", result.Error, result.AttemptsRemaining)
		}
		return fmt.Errorf("exit denied: %s", result.Error)
	}
	return nil
}

// Run exposes the Linux/Kylin StatusNotifierItem only in a desktop session.
// No DISPLAY and no WAYLAND_DISPLAY means the headless CLI is the sole UI.
func Run(ctx context.Context, address string) error {
	return RunWithOptions(ctx, address, false)
}

// RunWithOptions starts the desktop tray and optionally opens the status/exit UI immediately.
func RunWithOptions(ctx context.Context, address string, openNow bool) error {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return nil
	}
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return fmt.Errorf("connect desktop session bus: %w", err)
	}
	defer conn.Close()
	d := &dialog{address: address}
	var startMu sync.Mutex
	var dialogURL string
	open := func() {
		startMu.Lock()
		url := dialogURL
		if url == "" {
			startedURL, err := d.start(ctx)
			if err != nil {
				startMu.Unlock()
				fmt.Fprintln(os.Stderr, "tray dialog:", err)
				return
			}
			dialogURL = startedURL
			url = startedURL
		}
		startMu.Unlock()
		if err := openBrowser(url); err != nil {
			go func() {
				if err := nativePasswordFallback(ctx, address); err != nil {
					fmt.Fprintln(os.Stderr, "native password dialog:", err)
				}
			}()
		}
	}
	item := &sniItem{activate: open}
	if err := conn.Export(item, sniPath, sniInterface); err != nil {
		return err
	}
	_, err = prop.Export(conn, sniPath, prop.Map{sniInterface: {
		"Category": {Value: "ApplicationStatus"}, "Id": {Value: "sentinel-inspect"}, "Status": {Value: "Active"}, "Title": {Value: "灵镜探针 (LingJing Agent)"}, "IconName": {Value: "security-high"}, "WindowId": {Value: uint32(0)},
	}})
	if err != nil {
		return err
	}
	name := fmt.Sprintf("org.kde.StatusNotifierItem-%d-1", os.Getpid())
	reply, err := conn.RequestName(name, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("register tray name: %v (%v)", err, reply)
	}
	call := conn.Object("org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher").CallWithContext(ctx, "org.kde.StatusNotifierWatcher.RegisterStatusNotifierItem", 0, name)
	if call.Err != nil {
		fmt.Fprintln(os.Stderr, "StatusNotifierWatcher unavailable; opening local dialog:", call.Err)
		open()
		<-ctx.Done()
		return nil // Browser/password fallback remains active without an SNI host.
	}
	if openNow {
		open()
	}
	<-ctx.Done()
	return nil
}
