package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
	"sentinel-inspect/agent/internal/config"
	"sentinel-inspect/agent/internal/guard"
	"sentinel-inspect/agent/internal/protection"
)

func main() {
	err := run(os.Args[1:])
	code := exitCode(err)
	if code == 1 {
		fmt.Fprintln(os.Stderr, err)
	}
	if code != 0 {
		os.Exit(code)
	}
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, guard.ErrAuthorizedExit) {
		return guard.AuthorizedExitCode
	}
	if errors.Is(err, guard.ErrHostShutdown) {
		return guard.HostShutdownExitCode
	}
	return 1
}
func run(args []string) error {
	fs := flag.NewFlagSet("sentinel-guard", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "encrypted agent configuration")
	keyPath := fs.String("key", "", "configuration key")
	guardSecretPath := fs.String("guard-secret", "", "Guard-only secret file")
	guardManifestPath := fs.String("guard-manifest", "", "Guard-only trusted enrollment manifest")
	guardAuditPath := fs.String("guard-audit", "", "Guard-only signed audit WAL")
	agentUID := fs.Uint("agent-uid", 0, "dedicated Linux Agent UID")
	agentGID := fs.Uint("agent-gid", 0, "dedicated Linux Agent GID")
	agentRestrictedSID := fs.String("agent-restricted-sid", "", "dedicated Windows Agent restricting SID")
	agentPath := fs.String("agent", "", "absolute sentinel-agent binary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !filepath.IsAbs(*cfgPath) || !filepath.IsAbs(*keyPath) || !filepath.IsAbs(*guardSecretPath) || !filepath.IsAbs(*guardManifestPath) || !filepath.IsAbs(*guardAuditPath) || !filepath.IsAbs(*agentPath) {
		return errors.New("config, key, guard-secret, guard-manifest, guard-audit and agent paths must be absolute")
	}
	if *guardManifestPath == *guardSecretPath || filepath.Dir(*guardManifestPath) != filepath.Dir(*guardSecretPath) ||
		*guardSecretPath == *cfgPath || *guardSecretPath == *keyPath || *guardSecretPath == *guardAuditPath ||
		*guardAuditPath == *cfgPath || *guardAuditPath == *keyPath {
		return errors.New("Guard-only paths must not overlap Agent configuration")
	}
	if runtime.GOOS == "linux" && (*agentUID == 0 || *agentGID == 0 || *agentUID > 1<<32-1 || *agentGID > 1<<32-1) {
		return errors.New("Linux Guard requires a dedicated non-root Agent UID and GID")
	}
	if runtime.GOOS == "windows" && *agentRestrictedSID != "S-1-5-12" {
		return errors.New("Windows Guard requires the fixed S-1-5-12 Restricted Code SID")
	}
	if err := validateAgentConfigOwner(*cfgPath, *keyPath, uint32(*agentUID)); err != nil {
		return err
	}
	manifest, err := config.LoadGuardManifest(*guardManifestPath)
	if err != nil {
		return err
	}
	if err := validateGuardManifestAncestry(*guardManifestPath); err != nil {
		return err
	}
	if err := validateGuardAuditAncestry(*guardAuditPath); err != nil {
		return err
	}
	agentDirs := []string{filepath.Dir(*cfgPath), filepath.Dir(*keyPath), filepath.Dir(manifest.AgentAuditPath)}
	guardDirs := []string{filepath.Dir(*guardSecretPath), filepath.Dir(*guardManifestPath), filepath.Dir(*guardAuditPath)}
	for _, guardDir := range guardDirs {
		for _, agentDir := range agentDirs {
			if directoriesOverlap(guardDir, agentDir) {
				return errors.New("Guard secret and WAL require OS-private directories disjoint from Agent state")
			}
		}
	}
	secret, err := config.LoadGuardSecret(*guardSecretPath)
	if err != nil {
		return err
	}
	defer clear(secret)
	log, err := auditlog.Open(*guardAuditPath, manifest.AgentID, secret)
	if err != nil {
		return err
	}
	defer log.Close()
	cfg := config.Config{AgentID: manifest.AgentID, ManagerURL: manifest.ManagerURL, CertPin: manifest.CertPin, GuardIPC: manifest.GuardIPC, AuditPath: manifest.AgentAuditPath}
	supervisor := &guard.Supervisor{
		Config: cfg, ConfigPath: *cfgPath, KeyPath: *keyPath, AgentBinary: *agentPath,
		Secret: secret, Audit: log, GuardAckPath: *guardAuditPath + ".ack", GuardSessionPath: *guardAuditPath + ".session", RootCAs: manifest.RootCAs(),
		AgentUID: uint32(*agentUID), AgentGID: uint32(*agentGID), AgentRestrictedSID: *agentRestrictedSID,
	}
	return platformRunGuard(supervisor, log)
}

func directoriesOverlap(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		a, b = strings.ToLower(a), strings.ToLower(b)
	}
	sep := string(os.PathSeparator)
	return a == b || strings.HasPrefix(a, b+sep) || strings.HasPrefix(b, a+sep)
}

func runObserved(supervisor *guard.Supervisor, log *auditlog.Log) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var hostShutdown atomic.Bool
	var shutdownAuditErr error // read only after Monitor's stop channel closes
	supervisor.HostShutdownObserved = hostShutdown.Load
	stop := protection.Monitor(ctx, func() bool { return false }, func(kind protection.StopKind, action string) {
		if kind == protection.HostShutdown {
			hostShutdown.Store(true)
			shutdownAuditErr = supervisor.RecordHostShutdown(action)
			return
		}
		_ = recordGuardStop(log, supervisor.Report, kind, action)
	})
	go func() { <-stop; cancel() }()
	err := supervisor.Run(ctx)
	if hostShutdown.Load() {
		// The supervisor may observe its child exiting before this callback's
		// bounded HTTPS report finishes. Do not exit the guard first.
		<-stop
		if shutdownAuditErr != nil {
			return fmt.Errorf("persist host shutdown audit: %w", shutdownAuditErr)
		}
		return guard.ErrHostShutdown
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// All host shutdown signals go through the shared Supervisor once gate. An
// unexpected stop retains its asynchronous live-report path.
func recordGuardStop(audit *auditlog.Log, report func(context.Context, auditlog.Event) error, kind protection.StopKind, action string) error {
	if kind == protection.HostShutdown {
		return errors.New("host shutdown requires shared supervisor recorder")
	}
	detail := map[string]any{"action": action, "source": "guard"}
	if kind == protection.UnexpectedStop {
		detail["offlineReason"] = "守护进程收到未授权停止信号 (" + action + ")，已拒绝退出"
	}
	event, err := audit.Append(string(kind), detail, time.Now())
	if err != nil {
		return err
	}
	if report == nil {
		return nil
	}
	send := func(timeout time.Duration) {
		reportCtx, reportCancel := context.WithTimeout(context.Background(), timeout)
		defer reportCancel()
		_ = report(reportCtx, event)
	}
	switch kind {
	case protection.UnexpectedStop:
		go send(3 * time.Second)
	}
	return nil
}
