// sentinel-ctl is the headless, masked-input exit client. It only speaks
// to the local agent IPC endpoint and has no direct service-control operations.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"sentinel-inspect/agent/internal/ipc"
	"golang.org/x/term"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("sentinel-ctl", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	address := fs.String("ipc", ipc.DefaultAddress(), "local agent IPC endpoint")
	if err := fs.Parse(args); err != nil {
		return err
	}
	remaining := fs.Args()
	if len(remaining) < 1 || len(remaining) > 2 || remaining[0] != "exit" || (len(remaining) == 2 && remaining[1] != "--offline") {
		return errors.New("usage: sentinel-ctl [-ipc local-endpoint] exit [--offline]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	mode := "online"
	challenge := ""
	if len(remaining) == 2 {
		mode = "offline_challenge"
		response, err := ipc.Exchange(ctx, *address, ipc.Request{Action: "challenge", Mode: mode})
		if err != nil {
			return err
		}
		if !response.OK {
			return fmt.Errorf("challenge denied: %s", response.Error)
		}
		challenge = response.Challenge
		fmt.Fprintf(os.Stdout, "Agent ID: %s\nOffline challenge: %s\n", response.AgentID, challenge)
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("masked exit code entry requires an interactive terminal")
	}
	fmt.Fprint(os.Stderr, "8-digit exit code: ")
	input, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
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
	result, err := ipc.Exchange(ctx, *address, ipc.Request{Action: "exit", Mode: mode, Code: code, Challenge: challenge})
	if err != nil {
		return err
	}
	if !result.OK {
		if result.AttemptsKnown {
			return fmt.Errorf("exit denied: %s (remaining attempts: %d)", result.Error, result.AttemptsRemaining)
		}
		return fmt.Errorf("exit denied: %s", result.Error)
	}
	fmt.Fprintln(os.Stdout, "Exit authorized")
	return nil
}
