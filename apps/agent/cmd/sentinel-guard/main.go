package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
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
	agentPath := fs.String("agent", "", "absolute sentinel-agent binary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !filepath.IsAbs(*cfgPath) || !filepath.IsAbs(*keyPath) || !filepath.IsAbs(*agentPath) {
		return errors.New("config, key and agent paths must be absolute")
	}
	cfg, err := config.LoadEncrypted(*cfgPath, *keyPath)
	if err != nil {
		return err
	}
	secret, err := cfg.Secret()
	if err != nil {
		return err
	}
	defer clear(secret)
	auditPath := cfg.AuditPath
	if auditPath == "" {
		auditPath = filepath.Join(filepath.Dir(*cfgPath), "audit.wal")
	}
	log, err := auditlog.Open(auditPath, cfg.AgentID, secret)
	if err != nil {
		return err
	}
	defer log.Close()
	supervisor := &guard.Supervisor{Config: cfg, ConfigPath: *cfgPath, KeyPath: *keyPath, AgentBinary: *agentPath, Secret: secret, Audit: log}
	return platformRunGuard(supervisor, log)
}

func runObserved(supervisor *guard.Supervisor, log *auditlog.Log) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := protection.Monitor(ctx, func() bool { return false }, func(kind protection.StopKind, action string) {
		_, _ = log.Append(string(kind), map[string]any{"action": action, "source": "guard"}, time.Now())
	})
	go func() { <-stop; cancel() }()
	if err := supervisor.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
