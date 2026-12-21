package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"sentinel-inspect/agent/internal/ipc"
)

func TestRejectsUnsupportedActionsBeforeContactingService(t *testing.T) {
	for _, args := range [][]string{nil, {"quit"}, {"exit", "--unsupported"}, {"exit", "--offline", "extra"}} {
		if err := run(args); err == nil {
			t.Errorf("accepted unsupported arguments %v", args)
		}
	}
}

func TestOnlineManualEntryDoesNotConsumeIPCDeadline(t *testing.T) {
	var stdout, stderr bytes.Buffer
	password := []byte("83476291")
	var contexts []context.Context
	deps := cliDependencies{
		requestContext: func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			contexts = append(contexts, ctx)
			return ctx, cancel
		},
		isTerminal: func() bool { return true },
		readPassword: func() ([]byte, error) {
			if len(contexts) != 0 {
				t.Fatal("IPC deadline started before masked entry finished")
			}
			return password, nil
		},
		exchange: func(ctx context.Context, address string, request ipc.Request) (ipc.Response, error) {
			if len(contexts) != 1 || ctx != contexts[0] || ctx.Err() != nil {
				t.Fatal("online exit did not receive a fresh, live IPC context")
			}
			if address != "local-test" || request.Action != "exit" || request.Mode != "online" || request.Code != "83476291" {
				t.Fatal("online exit request was not forwarded correctly")
			}
			return ipc.Response{OK: true}, nil
		},
		stdout: &stdout,
		stderr: &stderr,
	}
	if err := runWithDependencies([]string{"-ipc", "local-test", "exit"}, deps); err != nil {
		t.Fatal(err)
	}
	if len(contexts) != 1 || contexts[0].Err() != context.Canceled {
		t.Fatal("online IPC context was not canceled after exchange")
	}
	for _, b := range password {
		if b != 0 {
			t.Fatal("masked input bytes were not zeroed")
		}
	}
	if strings.Contains(stdout.String()+stderr.String(), "83476291") {
		t.Fatal("exit code was printed to CLI output")
	}
}

func TestOfflineManualEntryGetsNewIPCDeadlineAfterChallenge(t *testing.T) {
	var stdout, stderr bytes.Buffer
	var contexts []context.Context
	deps := cliDependencies{
		requestContext: func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			contexts = append(contexts, ctx)
			return ctx, cancel
		},
		isTerminal: func() bool { return true },
		readPassword: func() ([]byte, error) {
			if len(contexts) != 1 || contexts[0].Err() != context.Canceled {
				t.Fatal("challenge IPC deadline was not released before masked entry")
			}
			return []byte("51638472"), nil
		},
		exchange: func(ctx context.Context, address string, request ipc.Request) (ipc.Response, error) {
			if ctx.Err() != nil || address != "local-test" {
				t.Fatal("offline exchange context is expired or endpoint changed")
			}
			switch request.Action {
			case "challenge":
				if len(contexts) != 1 || request.Mode != "offline_challenge" {
					t.Fatal("invalid offline challenge request")
				}
				return ipc.Response{OK: true, AgentID: "agent-test", Challenge: "AB12CD"}, nil
			case "exit":
				if len(contexts) != 2 || ctx != contexts[1] || contexts[0].Err() != context.Canceled ||
					request.Mode != "offline_challenge" || request.Challenge != "AB12CD" || request.Code != "51638472" {
					t.Fatal("offline exit did not use a fresh IPC context and issued challenge")
				}
				return ipc.Response{OK: true}, nil
			default:
				t.Fatalf("unexpected IPC action: %s", request.Action)
				return ipc.Response{}, nil
			}
		},
		stdout: &stdout,
		stderr: &stderr,
	}
	if err := runWithDependencies([]string{"-ipc", "local-test", "exit", "--offline"}, deps); err != nil {
		t.Fatal(err)
	}
	if len(contexts) != 2 || contexts[1].Err() != context.Canceled {
		t.Fatal("offline exit IPC context was not canceled after exchange")
	}
	if strings.Contains(stdout.String()+stderr.String(), "51638472") {
		t.Fatal("exit code was printed to CLI output")
	}
}
