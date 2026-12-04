// Package guard authenticates a supervised local agent before accepting its
// heartbeat or one-time release permit. It installs no background service.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"time"

	"sentinel-inspect/agent/internal/exitauth"
	"sentinel-inspect/agent/internal/ipc"
)

func Address(configured string) string {
	if configured != "" {
		return configured
	}
	if runtime.GOOS == "windows" {
		return "\\\\.\\pipe\\SentinelAgent-guard"
	}
	return "/run/sentinel-agent/guard/guard.sock"
}

func exchange(ctx context.Context, address string, value map[string]any) error {
	conn, err := ipc.Dial(ctx, Address(address))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline := time.Now().Add(2 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	timer := time.AfterFunc(time.Until(deadline), func() { _ = conn.Close() })
	defer timer.Stop()
	if err := json.NewEncoder(conn).Encode(value); err != nil {
		return err
	}
	var response map[string]json.RawMessage
	decoder := json.NewDecoder(io.LimitReader(conn, 4096))
	if err := decoder.Decode(&response); err != nil {
		return err
	}
	var ok bool
	if err := json.Unmarshal(response["ok"], &ok); err != nil {
		return err
	}
	if !ok {
		var reason string
		_ = json.Unmarshal(response["error"], &reason)
		if reason == "" {
			reason = "guard rejected request"
		}
		return errors.New(reason)
	}
	return nil
}

// Pulse is accepted only from the launched child PID.
func Pulse(ctx context.Context, address string) error {
	return exchange(ctx, address, map[string]any{"action": "pulse"})
}

func SendPermit(ctx context.Context, address string, permit exitauth.ExitPermit) error {
	return exchange(ctx, address, map[string]any{"action": "permit", "permit": permit})
}
