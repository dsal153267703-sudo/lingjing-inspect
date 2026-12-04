package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRequestValidation(t *testing.T) {
	valid := []Request{{Action: "challenge", Mode: "offline_challenge"}, {Action: "exit", Mode: "online", Code: "00123456"}, {Action: "exit", Mode: "offline_challenge", Code: "00123456", Challenge: "A7K9P2"}}
	for _, req := range valid {
		if err := req.Validate(); err != nil {
			t.Errorf("valid request %+v: %v", req, err)
		}
	}
	invalid := []Request{{Action: "exit", Mode: "online", Code: "1234567"}, {Action: "exit", Mode: "online", Code: "12345678", Challenge: "A7K9P2"}, {Action: "exit", Mode: "offline_challenge", Code: "12345678", Challenge: "a7k9p2"}, {Action: "challenge", Mode: "offline_challenge", Code: "12345678"}, {Action: "exec", Code: "12345678"}}
	for _, req := range invalid {
		if err := req.Validate(); err == nil {
			t.Errorf("accepted invalid request %+v", req)
		}
	}
}

func TestStrictBoundedMessage(t *testing.T) {
	for _, value := range []string{`{"action":"challenge","mode":"offline_challenge","unexpected":true}` + "\n", `{"action":"challenge","mode":"offline_challenge"} {}` + "\n", strings.Repeat(" ", maxMessage+1) + "\n", `{"action":"challenge","mode":"offline_challenge"}`} {
		server, client := net.Pipe()
		go func() { defer client.Close(); _, _ = client.Write([]byte(value)) }()
		_, err := ReadRequest(server)
		_ = server.Close()
		if err == nil {
			t.Errorf("accepted malformed %d byte request", len(value))
		}
	}
}

func TestLocalExchange(t *testing.T) {
	address := filepath.Join(t.TempDir(), "agent.sock")
	if runtime.GOOS == "windows" {
		address = fmt.Sprintf(`\\.\pipe\SentinelAgent-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	}
	listener, err := Listen(address, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	served := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := listener.Accept()
			if err != nil {
				served <- err
				return
			}
			pid, err := PeerPID(conn)
			if err != nil || pid != os.Getpid() {
				_ = conn.Close()
				served <- fmt.Errorf("unauthenticated peer PID %d: %v", pid, err)
				return
			}
			request, err := ReadRequest(conn)
			if err != nil {
				_ = conn.Close()
				served <- err
				return
			}
			if request.Action != "challenge" || request.Mode != "offline_challenge" {
				_ = conn.Close()
				served <- fmt.Errorf("wrong request: %+v", request)
				return
			}
			if err := WriteResponse(conn, Response{OK: true, AgentID: "test-agent", Challenge: "A7K9P2"}); err != nil {
				_ = conn.Close()
				served <- err
				return
			}
			_ = conn.Close()
		}
		served <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		response, err := Exchange(ctx, address, Request{Action: "challenge", Mode: "offline_challenge"})
		if err != nil {
			t.Fatal(err)
		}
		if response.AgentID != "test-agent" || response.Challenge != "A7K9P2" {
			t.Fatalf("wrong response: %+v", response)
		}
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

func TestCloseInterruptsAccept(t *testing.T) {
	address := filepath.Join(t.TempDir(), "agent.sock")
	if runtime.GOOS == "windows" {
		address = fmt.Sprintf(`\\.\pipe\SentinelAgent-close-%d-%d`, os.Getpid(), time.Now().UnixNano())
	}
	listener, err := Listen(address, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := listener.Accept(); done <- err }()
	time.Sleep(10 * time.Millisecond)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted after close")
		}
	case <-time.After(time.Second):
		t.Fatal("Accept did not unblock on Close")
	}
}
