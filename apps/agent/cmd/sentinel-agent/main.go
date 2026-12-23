package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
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
	"sentinel-inspect/agent/internal/joboutbox"
	"sentinel-inspect/agent/internal/protection"
	"sentinel-inspect/agent/internal/protocol"
	"sentinel-inspect/agent/internal/transport"
)

type agent struct {
	cfg        config.Config
	log        *auditlog.Log
	outbox     *joboutbox.Store
	secret     []byte
	authorized atomic.Bool
	guardAlive atomic.Bool
	guardLost  atomic.Bool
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
	inspectInstallPaths := flag.Bool("inspect-install-paths", false, "print non-secret installation paths (elevated local operator only)")
	inspectAgentUID := flag.Uint("inspect-agent-uid", 0, "expected dedicated Linux Agent UID for root-only path inspection")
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
	if !*inspectInstallPaths && *inspectAgentUID != 0 {
		log.Fatal("--inspect-agent-uid requires --inspect-install-paths")
	}
	var cfg config.Config
	var err error
	if *inspectInstallPaths && runtime.GOOS == "linux" && *inspectAgentUID != 0 {
		if *inspectAgentUID > 1<<32-1 {
			log.Fatal("invalid dedicated Agent UID")
		}
		cfg, err = config.LoadEncryptedForGuard(*configPath, *keyPath, uint32(*inspectAgentUID))
	} else {
		cfg, err = config.LoadEncrypted(*configPath, *keyPath)
	}
	if err != nil {
		log.Fatal(err)
	}
	if *inspectInstallPaths {
		if !canInspectInstallPaths() {
			log.Fatal("installation path inspection requires Linux root or elevated Windows operator")
		}
		control := cfg.ControlIPC
		if control == "" || control == "/run/sentinel-agent/control.sock" {
			control = ipc.DefaultAddress()
		}
		if err := json.NewEncoder(os.Stdout).Encode(struct {
			DesktopUID uint32 `json:"desktopUid"`
			ControlIPC string `json:"controlIpc"`
			AuditPath  string `json:"auditPath"`
			GuardIPC   string `json:"guardIpc"`
			CAPath     string `json:"caPath"`
		}{cfg.DesktopUID, control, cfg.AuditPath, cfg.GuardIPC, cfg.CAPath}); err != nil {
			log.Fatal(err)
		}
		return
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
	outboxDir := filepath.Join(filepath.Dir(cfg.AuditPath), "job-outbox")
	outbox, err := joboutbox.Open(outboxDir)
	if err != nil {
		log.Fatalf("OPERATOR ACTION REQUIRED: job outbox unavailable at %s; preserve files and repair storage before restarting Agent: %v", outboxDir, err)
	}
	a := &agent{cfg: cfg, log: audit, outbox: outbox, secret: secret}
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
	if kind == protection.UnexpectedStop {
		fields["offlineReason"] = "收到未授权终止指令 (" + detail + ")"
	} else if kind == protection.HostShutdown {
		fields["offlineReason"] = "宿主机正常关机或重启"
		if bootID, err := currentBootID(); err == nil {
			fields["bootId"] = bootID
		}
	} else if kind == protection.AuthorizedStop {
		fields["offlineReason"] = "已获得管理员授权退出"
	}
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
	a.pending = make(map[string]pendingExit)
	rootCAs, err := a.cfg.RootCAs()
	if err != nil {
		return err
	}
	a.client = &transport.Client{
		URL: a.cfg.ManagerURL, Token: a.cfg.Token, CertPin: a.cfg.CertPin, RootCAs: rootCAs,
		Hello: a.hello, AuditSnapshot: a.auditSnapshot, Handle: a.handle,
		GuardAlive:  a.guardAlive.Load,
		OnConnected: a.flushPendingJobs,
		OnError:     func(err error) { log.Printf("manager connection unavailable: %v", redact(err)) },
	}
	if a.outbox == nil {
		return errors.New("durable job outbox is required before connecting to the manager")
	}
	if err := a.firstGuardPulse(ctx); err != nil {
		return err
	}
	go a.pulseGuard(ctx)
	address := a.cfg.ControlIPC
	if address == "" {
		address = ipc.DefaultAddress()
	} else if runtime.GOOS == "linux" && address == "/run/sentinel-agent/control.sock" {
		// Migrate only the legacy default. A non-root Agent must not regain
		// write access to the shared parent containing the Guard socket.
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
	err = a.client.Run(ctx)
	if err != nil {
		return err
	}
	if a.guardLost.Load() && !a.authorized.Load() {
		return errors.New("local guard heartbeat lost; exiting for service restart")
	}
	return nil
}

// A handshake or TLS error may include the URL query containing a token. Never
// copy it into service logs.
func redact(error) error {
	return errors.New("connection failed or closed; inspect local status without logging the URL")
}

func (a *agent) hello() (protocol.Hello, error) {
	snapshot, err := a.log.Snapshot()
	if err != nil {
		return protocol.Hello{}, err
	}
	defer snapshot.Close()
	audits, tip, err := pendingForHello(snapshot)
	if err != nil {
		return protocol.Hello{}, err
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
	bootID, err := currentBootID()
	if err != nil {
		return protocol.Hello{}, fmt.Errorf("real host boot identifier unavailable: %w", err)
	}
	var proof *protocol.HelloAuthProof
	if len(a.secret) == 32 {
		var rawNonce [16]byte
		if _, err := rand.Read(rawNonce[:]); err == nil {
			ts := time.Now().UnixMilli()
			nonce := hex.EncodeToString(rawNonce[:])
			mac := hmac.New(sha256.New, a.secret)
			if tip == nil {
				fmt.Fprintf(mac, "SENTINEL-HELLO-v1|%s|%s|%d|%s", a.cfg.AgentID, bootID, ts, nonce)
			} else {
				fmt.Fprintf(mac, "SENTINEL-HELLO-v2|%s|%s|%d|%s|%d|%s", a.cfg.AgentID, bootID, ts, nonce, tip.Sequence, tip.Signature)
			}
			proof = &protocol.HelloAuthProof{TS: ts, Nonce: nonce, Sig: hex.EncodeToString(mac.Sum(nil))}
		}
	}
	frame := protocol.Hello{T: "hello", AgentID: a.cfg.AgentID, Hostname: host, OSType: osType, OSDistro: distro, OSArch: runtime.GOARCH, IPAddrs: addresses, AgentVersion: a.cfg.Version, GuardEnabled: a.guardAlive.Load(), BootID: bootID, PendingAudits: audits, AuthProof: proof}
	if tip != nil {
		frame.SyncVersion = 2
		frame.WalTip = tip
	}
	return frame, nil
}

type helloAuditSnapshot interface {
	Count() int
	Signature() string
	Batch(after, maxEvents, maxBytes int) ([]auditlog.Event, error)
}

func pendingForHello(snapshot helloAuditSnapshot) ([]protocol.PendingAudit, *protocol.WalCursor, error) {
	var tip *protocol.WalCursor
	audits := make([]protocol.PendingAudit, 0, min(snapshot.Count(), 1024))
	if snapshot.Count() <= 1024 {
		bytesUsed := 0
		for after := 0; after < snapshot.Count(); {
			remaining := 7<<20 - bytesUsed
			if remaining <= 0 {
				break
			}
			batch, err := snapshot.Batch(after, min(256, snapshot.Count()-after), remaining)
			if err != nil {
				if strings.Contains(err.Error(), "single audit event exceeds batch budget") {
					break
				}
				return nil, nil, err
			}
			for _, event := range batch {
				encoded, err := json.Marshal(event)
				if err != nil {
					return nil, nil, err
				}
				bytesUsed += len(encoded) + 1
				audits = append(audits, protocol.PendingAudit{
					EventID: event.EventID, EventType: event.EventType, OccurredAt: event.OccurredAt,
					Detail: event.Detail, Signature: event.Signature,
				})
			}
			after += len(batch)
		}
	}
	if len(audits) != snapshot.Count() {
		// Never truncate a v1 hello. A v2 handshake replays every verified
		// event from the manager's durable acknowledgement cursor instead.
		tip = &protocol.WalCursor{Sequence: snapshot.Count(), Signature: snapshot.Signature()}
		audits = []protocol.PendingAudit{}
	}
	return audits, tip, nil
}

type agentAuditSnapshot struct{ snapshot *auditlog.Snapshot }

func (s *agentAuditSnapshot) Count() int        { return s.snapshot.Count() }
func (s *agentAuditSnapshot) Signature() string { return s.snapshot.Signature() }
func (s *agentAuditSnapshot) Close() error      { return s.snapshot.Close() }
func (s *agentAuditSnapshot) Batch(after, maxEvents, maxBytes int) ([]protocol.PendingAudit, error) {
	all, err := s.snapshot.Batch(after, maxEvents, maxBytes)
	if err != nil {
		return nil, err
	}
	events := make([]protocol.PendingAudit, 0, len(all))
	for _, event := range all {
		events = append(events, protocol.PendingAudit{
			EventID: event.EventID, EventType: event.EventType, OccurredAt: event.OccurredAt,
			Detail: event.Detail, Signature: event.Signature,
		})
	}
	return events, nil
}

func (a *agent) auditSnapshot() (transport.AuditSnapshot, error) {
	snapshot, err := a.log.Snapshot()
	if err != nil {
		return nil, err
	}
	return &agentAuditSnapshot{snapshot: snapshot}, nil
}

func (a *agent) reportOutboxFault(reqID string, err error) {
	log.Printf("OPERATOR ACTION REQUIRED: Agent job result reqId=%s is not durably deliverable; preserve job-outbox beside audit WAL, inspect storage and reconcile with manager before retry: %v", reqID, err)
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
	case protocol.JobAck:
		if a.outbox != nil {
			if _, err := a.outbox.AckWithError(request.ReqID, request.SHA256, request.Status); err != nil {
				// A rejected ACK is not permission to discard forensic evidence. The
				// operator must resolve the manager-side job and obtain a verified
				// accepted/duplicate receipt; never silently delete the local result.
				a.reportOutboxFault(request.ReqID, err)
			}
		}
		return nil, nil
	case protocol.ReadOnlyProbe:
		if a.outbox != nil {
			cached, ok, err := a.outbox.Get(request.ReqID)
			if err != nil {
				a.reportOutboxFault(request.ReqID, err)
				return nil, fmt.Errorf("unable to verify cached probe result: %w", err)
			}
			if ok {
				return framesFromOutboxEntry(cached)
			}
			if !a.outbox.TryBegin(request.ReqID) {
				// Already executing this exact reqID locally; avoid duplicate work.
				return nil, nil
			}
			defer a.outbox.End(request.ReqID)
		}
		data, err := executor.ExecuteProbe(ctx, request.ProbeKey, request.Params, request.TimeoutMS)
		if err != nil {
			errText := boundError(err)
			if a.outbox != nil {
				if _, persistErr := a.outbox.Put(request.ReqID, "probe", false, nil, errText); persistErr != nil {
					a.reportOutboxFault(request.ReqID, persistErr)
					return nil, fmt.Errorf("unable to persist failed probe result: %w", persistErr)
				}
			}
			return []any{protocol.Result{T: "result", ReqID: request.ReqID, OK: false, Error: errText, JobKind: "probe"}}, nil
		}
		if a.outbox != nil {
			if _, err := a.outbox.Put(request.ReqID, "probe", true, data, ""); err != nil {
				a.reportOutboxFault(request.ReqID, err)
				return nil, fmt.Errorf("unable to persist probe result: %w", err)
			}
		}
		return streamFrames(request.ReqID, data, false)
	case protocol.SBOMCollect:
		if a.outbox != nil {
			cached, ok, err := a.outbox.Get(request.ReqID)
			if err != nil {
				a.reportOutboxFault(request.ReqID, err)
				return nil, fmt.Errorf("unable to verify cached SBOM result: %w", err)
			}
			if ok {
				return framesFromOutboxEntry(cached)
			}
			if !a.outbox.TryBegin(request.ReqID) {
				return nil, nil
			}
			defer a.outbox.End(request.ReqID)
		}
		collectCtx, cancel := context.WithTimeout(ctx, 115*time.Second)
		defer cancel()
		components, err := collector.Collect(collectCtx, request.Scopes)
		if err != nil {
			errText := boundError(err)
			if a.outbox != nil {
				if _, persistErr := a.outbox.Put(request.ReqID, "sbom", false, nil, errText); persistErr != nil {
					a.reportOutboxFault(request.ReqID, persistErr)
					return nil, fmt.Errorf("unable to persist failed SBOM result: %w", persistErr)
				}
			}
			return []any{protocol.Result{T: "result", ReqID: request.ReqID, OK: false, Error: errText, JobKind: "sbom"}}, nil
		}
		if components == nil {
			components = []collector.Component{}
		}
		data, err := json.Marshal(components)
		if err != nil {
			return nil, err
		}
		return a.persistSBOMResult(request.ReqID, data)
	default:
		return nil, nil
	}
}

func (a *agent) persistSBOMResult(reqID string, data []byte) ([]any, error) {
	if a.outbox == nil {
		return nil, errors.New("durable job outbox is required before reporting SBOM results")
	}
	if len(data) > protocol.MaxStreamBytes {
		errText := fmt.Sprintf("SBOM result exceeds 32 MiB manager limit (%d bytes); collect narrower scopes", len(data))
		if _, err := a.outbox.Put(reqID, "sbom", false, nil, errText); err != nil {
			a.reportOutboxFault(reqID, err)
			return nil, fmt.Errorf("unable to persist oversize SBOM failure: %w", err)
		}
		return []any{protocol.Result{T: "result", ReqID: reqID, OK: false, Error: errText, JobKind: "sbom"}}, nil
	}
	if _, err := a.outbox.Put(reqID, "sbom", true, data, ""); err != nil {
		a.reportOutboxFault(reqID, err)
		return nil, fmt.Errorf("unable to persist SBOM result: %w", err)
	}
	return streamFrames(reqID, data, true)
}

func (a *agent) flushPendingJobs(ctx context.Context) {
	if a.outbox == nil || a.client == nil {
		return
	}
	entries, err := a.outbox.Pending()
	if err != nil {
		a.reportOutboxFault("all-pending", err)
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		frames, err := framesFromOutboxEntry(entry)
		if err != nil {
			continue
		}
		for _, frame := range frames {
			if err := a.client.Submit(ctx, frame); err != nil {
				return
			}
		}
	}
}

func framesFromOutboxEntry(entry joboutbox.Entry) ([]any, error) {
	if !entry.OK {
		return []any{protocol.Result{
			T:       "result",
			ReqID:   entry.ReqID,
			OK:      false,
			Error:   entry.Error,
			JobKind: entry.JobKind,
		}}, nil
	}
	data, err := entry.Data()
	if err != nil {
		return nil, err
	}
	return streamFrames(entry.ReqID, data, entry.JobKind == "sbom")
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
		return nil, errors.New("response exceeds manager stream limit; do not transmit an unpersisted result")
	}
	jobKind := "probe"
	if report {
		jobKind = "sbom"
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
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
	out = append(out, protocol.Result{T: "result", ReqID: reqID, OK: true, SHA256: digest, JobKind: jobKind})
	return out, nil
}
