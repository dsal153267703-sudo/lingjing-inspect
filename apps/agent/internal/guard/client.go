// Package guard authenticates a supervised local agent before accepting its
// heartbeat or one-time release permit. It installs no background service.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"runtime"
	"time"

	"sentinel-inspect/agent/internal/exitauth"
	"sentinel-inspect/agent/internal/ipc"
)

// Tests replace this package-local dial only for randomized fixture pipe
// names. Production always uses ipc.Dial and its kernel server-token check.
var dialGuardPipe = func(ctx context.Context, address string) (net.Conn, error) { return ipc.Dial(ctx, address) }

func Address(configured string) string {
	if configured != "" {
		return configured
	}
	if runtime.GOOS == "windows" {
		return "\\\\.\\pipe\\SentinelAgent-guard"
	}
	return "/run/sentinel-agent/guard/guard.sock"
}

type guardReply struct {
	OK                bool   `json:"ok"`
	Error             string `json:"error,omitempty"`
	Challenge         string `json:"challenge,omitempty"`
	AttemptsRemaining int    `json:"attemptsRemaining,omitempty"`
	AttemptsKnown     bool   `json:"attemptsKnown,omitempty"`
}

func exchangeReply(ctx context.Context, address string, value map[string]any) (guardReply, error) {
	conn, err := dialGuardPipe(ctx, Address(address))
	if err != nil {
		return guardReply{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	maxWait := 2 * time.Second
	if value["action"] == "permit" {
		maxWait = 8 * time.Second
	}
	deadline := time.Now().Add(maxWait)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	timer := time.AfterFunc(time.Until(deadline), func() { _ = conn.Close() })
	defer timer.Stop()
	if err := json.NewEncoder(conn).Encode(value); err != nil {
		return guardReply{}, err
	}
	var response guardReply
	decoder := json.NewDecoder(io.LimitReader(conn, 4096))
	if err := decoder.Decode(&response); err != nil {
		return guardReply{}, err
	}
	if !response.OK {
		if response.Error == "" {
			response.Error = "guard rejected request"
		}
		return response, errors.New(response.Error)
	}
	return response, nil
}

func exchange(ctx context.Context, address string, value map[string]any) error {
	_, err := exchangeReply(ctx, address, value)
	return err
}

// Pulse is accepted only from the launched child PID.
func Pulse(ctx context.Context, address string) error {
	return exchange(ctx, address, map[string]any{"action": "pulse"})
}

// PulseWithStatus reports both process liveness and live manager connectivity
// to sentinel-guard so prolonged offline states trigger an automatic host restart.
func PulseWithStatus(ctx context.Context, address string, connected bool) error {
	return exchange(ctx, address, map[string]any{"action": "pulse", "connected": connected})
}

func SendPermit(ctx context.Context, address string, permit exitauth.ExitPermit) error {
	return exchange(ctx, address, map[string]any{"action": "permit", "permit": permit})
}

func OfflineChallenge(ctx context.Context, address string) (string, error) {
	response, err := exchangeReply(ctx, address, map[string]any{"action": "offline_challenge"})
	if err != nil {
		return "", err
	}
	if !exitauth.VerifyChallengeFormat(response.Challenge) {
		return "", errors.New("guard returned an invalid challenge")
	}
	return response.Challenge, nil
}

func VerifyOffline(ctx context.Context, address, challenge, code string) (int, bool, error) {
	if !exitauth.VerifyChallengeFormat(challenge) || exitauth.ParseCode(code) != nil {
		return 0, false, errors.New("invalid offline response")
	}
	response, err := exchangeReply(ctx, address, map[string]any{"action": "offline_exit", "challenge": challenge, "code": code})
	return response.AttemptsRemaining, response.AttemptsKnown, err
}
