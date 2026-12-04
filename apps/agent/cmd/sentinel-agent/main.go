package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/collector"
	"sentinel-inspect/agent/internal/config"
	"sentinel-inspect/agent/internal/executor"
	"sentinel-inspect/agent/internal/exitauth"
	"sentinel-inspect/agent/internal/ipc"
	"sentinel-inspect/agent/internal/protection"
	"sentinel-inspect/agent/internal/protocol"
	"sentinel-inspect/agent/internal/transport"
)

type agent struct {
	cfg        config.Config
	log        *auditlog.Log
	secret     []byte
	authorized atomic.Bool
	guardAlive atomic.Bool
	offline    *exitauth.OfflineVerifier
	client     *transport.Client
	cancel     context.CancelFunc
	mu         sync.Mutex
	grantID    string
	grantUntil int64
	pending    map[string]pendingExit
}

type pendingExit struct {
	authID string
	reply  chan ipc.Response
}

func main() {
	configPath := flag.String("config", "", "path to encrypted agent configuration")
	keyPath := flag.String("key", "", "path to its separate local encryption key")
	enroll := flag.Bool("enroll-stdin", false, "create initial encrypted configuration from local stdin JSON")
	flag.Parse()
	if *configPath == "" || *keyPath == "" {
		log.Fatal("--config and --key are required")
	}
	if *enroll {
		cfg, err := readEnrollment(os.Stdin)
		if err != nil {
			log.Fatal("invalid enrollment input")
		}
		if err := config.CreateEncrypted(*configPath, *keyPath, cfg); err != nil {
			log.Fatal(err)
		}
		return
	}
	cfg, err := config.LoadEncrypted(*configPath, *keyPath)
	if err != nil {
		log.Fatal(err)
	}
	secret, err := cfg.Secret()
	if err != nil {
		log.Fatal(err)
	}
	defer clear(secret)
	if cfg.AuditPath == "" {
		log.Fatal("auditPath is required")
	}
	audit, err := auditlog.Open(cfg.AuditPath, cfg.AgentID, secret)
	if err != nil {
		log.Fatal(err)
	}
	defer audit.Close()
	a := &agent{cfg: cfg, log: audit, secret: secret}
	if err := platformRun(a); err != nil {
		log.Fatal(err)
	}
}

func readEnrollment(reader io.Reader) (config.Config, error) {
	var cfg config.Config
	data, err := io.ReadAll(io.LimitReader(reader, 64<<10+1))
	if err != nil || len(data) > 64<<10 {
		return cfg, errors.New("enrollment input exceeds 64 KiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return cfg, err
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return config.Config{}, errors.New("trailing enrollment input")
	}
	return cfg, nil
}

func (a *agent) auditStop(kind protection.StopKind, detail string) {
	observed := time.Now()
	fields := map[string]any{"source": "agent", "action": detail, "eventType": string(kind)}
	event, err := a.log.Append(string(kind), fields, observed)
	if err != nil {
		log.Printf("failed to record stop event: %v", err)
	}
	if (kind != protection.UnexpectedStop && kind != protection.HostShutdown) || a.client == nil || !a.client.Connected() {
		return
	}
	id := event.EventID
	if id == "" {
		id = protocol.NewEventID()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	frameType := "abnormal_exit_attempt"
	if kind == protection.HostShutdown {
		frameType = "guard_alert"
	}
	liveFields := make(map[string]any, len(fields)+3)
	for key, value := range fields {
		liveFields[key] = value
	}
	if err == nil {
		liveFields["walSequence"] = int64(event.Sequence)
		liveFields["walPrevious"] = event.Previous
		liveFields["walSignature"] = event.Signature
	}
	if err := a.client.Submit(ctx, protocol.Alert{T: frameType, EventID: id, SignalOrAction: detail, ActorUser: "unknown", OccurredAt: observed.UnixMilli(), Detail: liveFields}); err != nil {
		log.Print("live stop alert unavailable; audit WAL retains the event when persisted")
	}
}
func (a *agent) run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.cancel = cancel
	offline, err := exitauth.NewOfflineVerifier(a.cfg.AgentID, a.secret, a.log)
	if err != nil {
		return err
	}
	a.offline = offline
	a.pending = make(map[string]pendingExit)
	a.client = &transport.Client{
		URL: a.cfg.ManagerURL, Token: a.cfg.Token, CertPin: a.cfg.CertPin, ExpectedDeviceSecret: a.secret,
		Hello: a.hello, Handle: a.handle,
		GuardAlive: a.guardAlive.Load,
		OnError:    func(err error) { log.Printf("manager connection unavailable: %v", redact(err)) },
	}
	if err := a.firstGuardPulse(ctx); err != nil {
		return err
	}
	go a.pulseGuard(ctx)
	address := a.cfg.ControlIPC
	if address == "" {
		address = ipc.DefaultAddress()
	}
	if runtime.GOOS == "linux" {
		if err := prepareControlDir(filepath.Dir(address), a.cfg.DesktopUID); err != nil {
			return err
		}
	}
	if err := ipc.ReclaimStaleSocket(address, a.cfg.DesktopUID); err != nil {
		return err
	}
	listener, err := ipc.Listen(address, a.cfg.DesktopUID)
	if err != nil {
		return err
	}
	defer func() {
		_ = listener.Close()
	}()
	go a.serveControl(ctx, listener)
	done := protection.Monitor(ctx, a.authorized.Load, a.auditStop)
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return a.client.Run(ctx)
}

// A handshake or TLS error may include the URL query containing a token. Never
// copy it into service logs.
func redact(error) error {
	return errors.New("connection failed or closed; inspect local status without logging the URL")
}

func (a *agent) hello() (protocol.Hello, error) {
	pending, err := a.log.Pending(1024)
	if err != nil {
		return protocol.Hello{}, err
	}
	audits := make([]protocol.PendingAudit, 0, len(pending))
	for _, event := range pending {
		audits = append(audits, protocol.PendingAudit{EventID: event.EventID, EventType: event.EventType, OccurredAt: event.OccurredAt, Detail: event.Detail, Signature: event.Signature})
	}
	host, err := os.Hostname()
	if err != nil {
		return protocol.Hello{}, err
	}
	if host == "" {
		return protocol.Hello{}, errors.New("hostname unavailable")
	}
	addresses := make([]string, 0)
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			addrs, e := iface.Addrs()
			if e != nil {
				continue
			}
			for _, addr := range addrs {
				ip, _, e := net.ParseCIDR(addr.String())
				if e == nil && ip != nil && len(addresses) < 128 {
					addresses = append(addresses, ip.String())
				}
			}
		}
	}
	distro := runtime.GOOS
	if runtime.GOOS == "linux" {
		if data, err := os.ReadFile("/etc/os-release"); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "PRETTY_NAME=") {
					distro = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"'")
					break
				}
			}
		}
	}
	if len(distro) > 256 {
		distro = distro[:256]
	}
	osType := runtime.GOOS
	if runtime.GOOS == "linux" && strings.Contains(strings.ToLower(distro), "kylin") {
		osType = "kylinos"
	}
	return protocol.Hello{T: "hello", AgentID: a.cfg.AgentID, Hostname: host, OSType: osType, OSDistro: distro, OSArch: runtime.GOARCH, IPAddrs: addresses, AgentVersion: a.cfg.Version, GuardEnabled: a.guardAlive.Load(), BootID: currentBootID(a.cfg.BootID), PendingAudits: audits}, nil
}

func (a *agent) handle(ctx context.Context, frame any) ([]any, error) {
	switch request := frame.(type) {
	case protocol.ExitGrantNotice:
		if request.ExpiresAt <= time.Now().UnixMilli() {
			return nil, nil
		}
		a.mu.Lock()
		a.grantID, a.grantUntil = request.AuthID, request.ExpiresAt
		a.mu.Unlock()
		return nil, nil
	case protocol.ExitApproved:
		a.mu.Lock()
		entry, pending := a.pending[request.ReqID]
		if !pending {
			a.mu.Unlock()
			return nil, nil
		}
		if request.ExitPermit.AuthID != entry.authID || a.grantID != entry.authID || a.grantUntil <= time.Now().UnixMilli() {
			a.mu.Unlock()
			a.deliver(request.ReqID, ipc.Response{Error: "approval does not match the pending authorization"})
			return nil, nil
		}
		p := exitauth.ExitPermit{AgentID: request.ExitPermit.AgentID, AuthID: request.ExitPermit.AuthID, ExpiresAt: request.ExitPermit.ExpiresAt, Nonce: request.ExitPermit.Nonce, Signature: request.ExitPermit.Signature}
		err := a.acceptPermit(ctx, p)
		a.mu.Unlock()
		if err != nil {
			a.deliver(request.ReqID, ipc.Response{Error: boundError(err)})
			return nil, nil
		}
		a.deliver(request.ReqID, ipc.Response{OK: true, AgentID: a.cfg.AgentID})
		return nil, nil
	case protocol.ExitDenied:
		a.deliver(request.ReqID, ipc.Response{Error: request.Reason})
		return nil, nil
	case protocol.ReadOnlyProbe:
		data, err := executor.ExecuteProbe(ctx, request.ProbeKey, request.Params, request.TimeoutMS)
		if err != nil {
			return []any{protocol.Result{T: "result", ReqID: request.ReqID, OK: false, Error: boundError(err)}}, nil
		}
		return streamFrames(request.ReqID, data, false)
	case protocol.SBOMCollect:
		components, err := collector.Collect(ctx, request.Scopes)
		if err != nil {
			return []any{protocol.Result{T: "result", ReqID: request.ReqID, OK: false, Error: boundError(err)}}, nil
		}
		data, err := json.Marshal(components)
		if err != nil {
			return nil, err
		}
		return streamFrames(request.ReqID, data, true)
	default:
		return nil, nil
	}
}
func boundError(err error) string {
	s := err.Error()
	if len(s) > 2048 {
		return s[:2048]
	}
	return s
}
func streamFrames(reqID string, data []byte, report bool) ([]any, error) {
	if len(data) > protocol.MaxStreamBytes {
		return []any{protocol.Result{T: "result", ReqID: reqID, OK: false, Error: "response exceeds stream limit"}}, nil
	}
	count := (len(data) + protocol.ChunkBytes - 1) / protocol.ChunkBytes
	if count == 0 {
		count = 1
	}
	out := make([]any, 0, count+2)
	if report {
		out = append(out, protocol.SBOMReport{T: "sbom_report", ReqID: reqID, TotalBytes: len(data)})
	}
	for i := 0; i < count; i++ {
		begin := i * protocol.ChunkBytes
		end := begin + protocol.ChunkBytes
		if end > len(data) {
			end = len(data)
		}
		out = append(out, protocol.Data{T: "data", ReqID: reqID, Seq: i, B64: base64.StdEncoding.EncodeToString(data[begin:end]), Done: i == count-1})
	}
	out = append(out, protocol.Result{T: "result", ReqID: reqID, OK: true})
	return out, nil
}
