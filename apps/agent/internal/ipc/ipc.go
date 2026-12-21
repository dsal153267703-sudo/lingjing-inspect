// Package ipc carries bounded local requests between the desktop UI and the agent.
// The OS-specific listener authenticates local peers before handing a connection
// to the JSON handler. No request contains a command, executable or file path.
package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"time"
)

type Request struct {
	Action    string `json:"action"`
	Mode      string `json:"mode,omitempty"`
	Code      string `json:"code,omitempty"`
	Challenge string `json:"challenge,omitempty"`
}

type Response struct {
	OK                bool   `json:"ok"`
	AgentID           string `json:"agentId,omitempty"`
	Hostname          string `json:"hostname,omitempty"`
	Version           string `json:"version,omitempty"`
	Connected         bool   `json:"connected,omitempty"`
	GuardAlive        bool   `json:"guardAlive,omitempty"`
	ProtectionState   string `json:"protectionState,omitempty"`
	GrantActive       bool   `json:"grantActive,omitempty"`
	Challenge         string `json:"challenge,omitempty"`
	AttemptsRemaining int    `json:"attemptsRemaining,omitempty"`
	AttemptsKnown     bool   `json:"attemptsKnown,omitempty"`
	Error             string `json:"error,omitempty"`
}

const maxMessage = 4096

const onlineExitExchangeTimeout = 35 * time.Second

func exchangeTimeout(request Request) time.Duration {
	if request.Action == "exit" && request.Mode == "online" {
		// The agent may wait up to 30 seconds for the manager's signed ExitPermit.
		// Do not close the local pipe first and misreport a valid approval as a timeout.
		return onlineExitExchangeTimeout
	}
	return 15 * time.Second
}

var codePattern = regexp.MustCompile(`^[0-9]{8}$`)
var challengePattern = regexp.MustCompile(`^[A-Z0-9]{6}$`)

func (r Request) Validate() error {
	switch r.Action {
	case "status":
		if r.Mode != "" || r.Code != "" || r.Challenge != "" {
			return errors.New("invalid status request")
		}
	case "challenge":
		if r.Mode != "offline_challenge" || r.Code != "" || r.Challenge != "" {
			return errors.New("invalid offline challenge request")
		}
	case "exit":
		if !codePattern.MatchString(r.Code) {
			return errors.New("exit code must be eight ASCII digits")
		}
		if r.Mode == "offline_challenge" {
			if !challengePattern.MatchString(r.Challenge) {
				return errors.New("offline challenge must be six uppercase ASCII letters or digits")
			}
		} else if r.Mode != "online" || r.Challenge != "" {
			return errors.New("invalid exit mode")
		}
	default:
		return errors.New("unknown local action")
	}
	return nil
}

func decodeOne[T any](r io.Reader, out *T) error {
	limited := &io.LimitedReader{R: r, N: maxMessage + 1}
	line, err := bufio.NewReader(limited).ReadBytes('\n')
	if err != nil || len(line) > maxMessage {
		return errors.New("local message missing terminator or exceeds size limit")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("decode local message: %w", err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing local message content")
	}
	return nil
}

// ReadRequest validates one request from an already-authenticated local peer.
func ReadRequest(conn net.Conn) (Request, error) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	timer := time.AfterFunc(10*time.Second, func() { _ = conn.Close() })
	defer timer.Stop()
	var request Request
	if err := decodeOne(conn, &request); err != nil {
		return Request{}, err
	}
	return request, request.Validate()
}

func WriteResponse(conn net.Conn, response Response) error {
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	timer := time.AfterFunc(10*time.Second, func() { _ = conn.Close() })
	defer timer.Stop()
	return json.NewEncoder(conn).Encode(response)
}

// Exchange sends one bounded request. The platform dialer only accepts a local
// UDS or named-pipe address; remote network destinations are not supported.
func Exchange(ctx context.Context, address string, request Request) (Response, error) {
	return exchangeWithDial(ctx, address, request, Dial)
}

func exchangeWithDial(
	ctx context.Context,
	address string,
	request Request,
	dial func(context.Context, string) (net.Conn, error),
) (Response, error) {
	if err := request.Validate(); err != nil {
		return Response{}, err
	}
	conn, err := dial(ctx, address)
	if err != nil {
		return Response{}, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	timeout := exchangeTimeout(request)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	timer := time.AfterFunc(timeout, func() { _ = conn.Close() })
	defer timer.Stop()
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return Response{}, err
	}
	var response Response
	if err := decodeOne(conn, &response); err != nil {
		return Response{}, err
	}
	if !response.OK && response.Error == "" {
		return Response{}, errors.New("local service returned an unspecified failure")
	}
	return response, nil
}
