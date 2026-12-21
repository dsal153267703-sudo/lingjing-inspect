// sentinel-ctl is the headless, masked-input exit client. It only speaks
// to the local agent IPC endpoint and has no direct service-control operations.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
	"sentinel-inspect/agent/internal/ipc"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type cliDependencies struct {
	exchange       func(context.Context, string, ipc.Request) (ipc.Response, error)
	requestContext func() (context.Context, context.CancelFunc)
	isTerminal     func() bool
	readPassword   func() ([]byte, error)
	stdout         io.Writer
	stderr         io.Writer
}

func run(args []string) error {
	return runWithDependencies(args, cliDependencies{
		exchange: ipc.Exchange,
		requestContext: func() (context.Context, context.CancelFunc) {
			// Online verification waits up to 30s in the agent for a manager reply.
			// The local caller must outlive both that wait and pipe cleanup.
			return context.WithTimeout(context.Background(), 40*time.Second)
		},
		isTerminal:   func() bool { return term.IsTerminal(int(os.Stdin.Fd())) },
		readPassword: func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) },
		stdout:       os.Stdout,
		stderr:       os.Stderr,
	})
}

func (deps cliDependencies) exchangeRequest(address string, request ipc.Request) (ipc.Response, error) {
	ctx, cancel := deps.requestContext()
	defer cancel()
	return deps.exchange(ctx, address, request)
}

func runWithDependencies(args []string, deps cliDependencies) error {
	fs := flag.NewFlagSet("sentinel-ctl", flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	address := fs.String("ipc", ipc.DefaultAddress(), "local agent IPC endpoint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	remaining := fs.Args()
	if len(remaining) < 1 || len(remaining) > 2 || remaining[0] != "exit" || (len(remaining) == 2 && remaining[1] != "--offline") {
		return errors.New("usage: sentinel-ctl [-ipc local-endpoint] exit [--offline]")
	}
	mode := "online"
	challenge := ""
	if len(remaining) == 2 {
		mode = "offline_challenge"
		response, err := deps.exchangeRequest(*address, ipc.Request{Action: "challenge", Mode: mode})
		if err != nil {
			return err
		}
		if !response.OK {
			return fmt.Errorf("challenge denied: %s", response.Error)
		}
		challenge = response.Challenge
		fmt.Fprintf(deps.stdout, "Agent ID: %s\nOffline challenge: %s\n", response.AgentID, challenge)
	}
	if !deps.isTerminal() {
		return errors.New("masked exit code entry requires an interactive terminal")
	}
	fmt.Fprint(deps.stderr, "8-digit exit code: ")
	input, err := deps.readPassword()
	fmt.Fprintln(deps.stderr)
	if err != nil {
		return fmt.Errorf("read masked exit code: %w", err)
	}
	code := strings.TrimSpace(string(input))
	for i := range input {
		input[i] = 0
	}
	if len(code) != 8 {
		return errors.New("exit code must have exactly eight digits")
	}
	result, err := deps.exchangeRequest(*address, ipc.Request{Action: "exit", Mode: mode, Code: code, Challenge: challenge})
	if err != nil {
		return err
	}
	if !result.OK {
		if result.AttemptsKnown {
			return fmt.Errorf("exit denied: %s (remaining attempts: %d)", result.Error, result.AttemptsRemaining)
		}
		return fmt.Errorf("exit denied: %s", result.Error)
	}
	fmt.Fprintln(deps.stdout, "Exit authorized")
	return nil
}
