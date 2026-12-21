package guard

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sentinel-inspect/agent/internal/exitauth"
)

func TestGuardWALReplaysContinuousPrefixAndSealsManagerCursor(t *testing.T) {
	s, _ := fixture(t)
	s.GuardAckPath = filepath.Join(t.TempDir(), "guard.wal.ack")
	first, err := s.Audit.Append("guard_detected_kill", map[string]any{"source": "guard"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.Audit.Append("abnormal_offline", map[string]any{"source": "guard"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/api/agents/v1/abnormal-exit" {
			t.Errorf("wrong route: %s", r.URL.Path)
		}
		var batch struct {
			AgentID string `json:"agentId"`
			Events  []struct {
				AgentID         string `json:"agentId"`
				GuardKeyVersion int    `json:"guardKeyVersion"`
				WalSequence     uint64 `json:"walSequence"`
				WalPrevious     string `json:"walPrevious"`
				Signature       string `json:"signature"`
			} `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Errorf("batch decode: %v", err)
			w.WriteHeader(400)
			return
		}
		if batch.AgentID != "agent-a" || len(batch.Events) != 2 || batch.Events[0].GuardKeyVersion != 2 || batch.Events[0].WalSequence != 1 || batch.Events[0].WalPrevious != "" || batch.Events[0].Signature != first.Signature || batch.Events[1].GuardKeyVersion != 2 || batch.Events[1].WalSequence != 2 || batch.Events[1].WalPrevious != first.Signature || batch.Events[1].Signature != second.Signature {
			t.Errorf("Guard batch did not preserve the signed contiguous WAL")
		}
		if requests == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"ok":true,"cursor":{"sequence":2,"signature":%q}}`, second.Signature)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	pin := sha256.Sum256(server.Certificate().Raw)
	s.Config.ManagerURL = "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent"
	s.Config.CertPin = fmt.Sprintf("%x", pin)
	s.RootCAs = pool
	if err := s.ReplayGuardWAL(context.Background()); err == nil {
		t.Fatal("failed Guard HTTP report advanced ACK")
	}
	if _, err := os.Stat(s.GuardAckPath); !os.IsNotExist(err) {
		t.Fatalf("ACK persisted before manager confirmation: %v", err)
	}
	if err := s.ReplayGuardWAL(context.Background()); err != nil {
		t.Fatal(err)
	}
	if requests != 2 {
		t.Fatalf("Guard did not retry exact prefix: requests=%d", requests)
	}
	if err := s.ReplayGuardWAL(context.Background()); err != nil || requests != 2 {
		t.Fatalf("acknowledged Guard WAL was resent: requests=%d err=%v", requests, err)
	}
	if err := os.WriteFile(s.GuardAckPath, []byte(`{"sequence":2,"signature":"tampered","mac":"fake"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplayGuardWAL(context.Background()); err == nil {
		t.Fatal("tampered Guard ACK accepted")
	}
}

func TestGuardRejectsFalseHTTPAckWithoutAdvancingLocalCursor(t *testing.T) {
	s, _ := fixture(t)
	s.GuardAckPath = filepath.Join(t.TempDir(), "guard.wal.ack")
	if _, err := s.Audit.Append("guard_detected_kill", map[string]any{"source": "guard"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true,"cursor":{"sequence":1,"signature":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}}`))
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	pin := sha256.Sum256(server.Certificate().Raw)
	s.Config.ManagerURL = "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent"
	s.Config.CertPin = fmt.Sprintf("%x", pin)
	s.RootCAs = pool
	if err := s.ReplayGuardWAL(context.Background()); err == nil {
		t.Fatal("false HTTP Guard cursor accepted")
	}
	if _, err := os.Stat(s.GuardAckPath); !os.IsNotExist(err) {
		t.Fatalf("false ACK persisted: %v", err)
	}
}

func TestGuardACKReplacementAndConcurrentReadersShareOneAtomicBoundary(t *testing.T) {
	s, _ := fixture(t)
	s.GuardAckPath = filepath.Join(t.TempDir(), "guard.wal.ack")
	signatures := make([]string, 0, 16)
	for index := 0; index < 16; index++ {
		event, err := s.Audit.Append("tamper_detected", map[string]any{"source": "guard", "index": index}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		signatures = append(signatures, event.Signature)
	}
	snapshot, err := s.Audit.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	if err := s.writeAck(guardAck{Sequence: 1, Signature: signatures[0]}); err != nil {
		t.Fatal(err)
	}
	writerDone := make(chan error, 1)
	go func() {
		for index := 1; index < len(signatures); index++ {
			if err := s.writeAck(guardAck{Sequence: uint64(index + 1), Signature: signatures[index]}); err != nil {
				writerDone <- err
				return
			}
		}
		writerDone <- nil
	}()
	last := uint64(1)
	for attempt := 0; attempt < 400; attempt++ {
		ack, err := s.readAck(snapshot)
		if err != nil {
			t.Fatalf("concurrent Guard ACK read failed: %v", err)
		}
		if ack.Sequence < last || ack.Sequence > uint64(len(signatures)) || ack.Signature != signatures[ack.Sequence-1] {
			t.Fatalf("Guard ACK reader observed a torn or rolled-back replacement: %+v", ack)
		}
		last = ack.Sequence
	}
	if err := <-writerDone; err != nil {
		t.Fatalf("concurrent Guard ACK replacement failed: %v", err)
	}
	ack, err := s.readAck(snapshot)
	if err != nil || ack.Sequence != uint64(len(signatures)) {
		t.Fatalf("final Guard ACK did not advance monotonically: %+v err=%v", ack, err)
	}
}

func TestGuardOnlinePermitIsDurableAndReportedBeforeRelease(t *testing.T) {
	s, address := fixture(t)
	s.GuardAckPath = filepath.Join(t.TempDir(), "guard.wal.ack")
	reported := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct {
			AgentID string `json:"agentId"`
			Events  []struct {
				EventType   string         `json:"eventType"`
				Signature   string         `json:"signature"`
				WalSequence uint64         `json:"walSequence"`
				Detail      map[string]any `json:"detail"`
			} `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || len(batch.Events) != 1 || batch.Events[0].EventType != "exit_authorized" || batch.Events[0].Detail["source"] != "guard" || batch.Events[0].Detail["bootId"] == "" {
			t.Errorf("Guard permit confirmation missing: %+v err=%v", batch, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reported <- struct{}{}
		w.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(w, `{"ok":true,"cursor":{"sequence":1,"signature":%q}}`, batch.Events[0].Signature)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	pin := sha256.Sum256(server.Certificate().Raw)
	s.Config.ManagerURL = "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent"
	s.Config.CertPin = fmt.Sprintf("%x", pin)
	s.RootCAs = pool
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	exited := make(chan error, 1)
	result := make(chan bool, 1)
	go func() { accepted, _, _ := s.watch(ctx, address, os.Getpid(), exited); result <- accepted }()
	ready := false
	for attempt := 0; attempt < 50; attempt++ {
		if PulseWithStatus(ctx, address, true) == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("Guard IPC unavailable")
	}
	permit, err := exitauth.IssuePermit(s.Secret, "agent-a", "grant-a", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := SendPermit(ctx, address, permit); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reported:
	default:
		t.Fatal("Guard released Agent before reporting its durable v2 confirmation")
	}
	if _, err := os.Stat(s.GuardAckPath); err != nil {
		t.Fatalf("Guard ACK was not persisted: %v", err)
	}
	exited <- nil
	if !<-result {
		t.Fatal("valid permit was not accepted")
	}
}

func TestExpiredPermitWakesGuardHTTPReplayWhileChildStillRuns(t *testing.T) {
	for _, reachable := range []bool{true, false} {
		name := "manager_online"
		if !reachable {
			name = "manager_offline_keeps_wal"
		}
		t.Run(name, func(t *testing.T) {
			s, address := fixture(t)
			s.GuardAckPath = filepath.Join(t.TempDir(), "guard.wal.ack")
			s.replayWake = make(chan struct{}, 1)
			s.ApprovedExitGrace = 150 * time.Millisecond
			s.WatchTickInterval = 10 * time.Millisecond
			s.PulseStaleTimeout = 5 * time.Second
			received := make(chan string, 4)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/agents/v1/abnormal-exit" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				var batch struct {
					Events []struct {
						EventType string         `json:"eventType"`
						Sequence  uint64         `json:"walSequence"`
						Signature string         `json:"signature"`
						Detail    map[string]any `json:"detail"`
					} `json:"events"`
				}
				if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || len(batch.Events) != 1 {
					t.Errorf("invalid Guard WAL batch: %+v err=%v", batch, err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				event := batch.Events[0]
				if event.EventType == "tamper_detected" && (event.Sequence != 2 || event.Detail["signalOrAction"] != "permit_exit_deadline_exceeded") {
					t.Errorf("wrong expired permit report: %+v", event)
				}
				select {
				case received <- event.EventType:
				default:
				}
				if event.EventType == "tamper_detected" && !reachable {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusAccepted)
				_, _ = fmt.Fprintf(w, `{"ok":true,"cursor":{"sequence":%d,"signature":%q}}`, event.Sequence, event.Signature)
			}))
			defer server.Close()
			pool := x509.NewCertPool()
			pool.AddCert(server.Certificate())
			pin := sha256.Sum256(server.Certificate().Raw)
			s.Config.ManagerURL = "wss" + strings.TrimPrefix(server.URL, "https") + "/ws/agent"
			s.Config.CertPin = fmt.Sprintf("%x", pin)
			s.RootCAs = pool
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			replayDone := make(chan struct{})
			go func() { s.ReplayLoop(ctx); close(replayDone) }()
			defer func() { cancel(); <-replayDone }()
			exited := make(chan error, 1)
			type outcome struct {
				approved bool
				err      error
			}
			result := make(chan outcome, 1)
			go func() {
				approved, _, err := s.watch(ctx, address, os.Getpid(), exited)
				result <- outcome{approved, err}
			}()
			ready := false
			for attempt := 0; attempt < 100; attempt++ {
				if Pulse(ctx, address) == nil {
					ready = true
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if !ready {
				t.Fatal("Guard IPC unavailable")
			}
			permit, err := exitauth.IssuePermit(s.Secret, "agent-a", "grant-timeout", time.Now().Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if err := SendPermit(ctx, address, permit); err != nil {
				t.Fatalf("valid permit rejected: %v", err)
			}
			select {
			case event := <-received:
				if event != "exit_authorized" {
					t.Fatalf("unexpected first Guard report: %s", event)
				}
			case <-time.After(time.Second):
				t.Fatal("Guard did not report authorization")
			}
			select {
			case event := <-received:
				if event != "tamper_detected" {
					t.Fatalf("unexpected Guard report after permit: %s", event)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("expired permit did not promptly reach Guard HTTP endpoint")
			}
			select {
			case got := <-result:
				t.Fatalf("child exited before timeout report: %+v", got)
			default:
			}
			if err := Pulse(ctx, address); err != nil {
				t.Fatalf("Guard was not supervising the still-live child: %v", err)
			}
			events, err := s.Audit.Events()
			if err != nil || len(events) != 2 || events[1].EventType != "tamper_detected" {
				t.Fatalf("expired permit evidence not durable: %+v err=%v", events, err)
			}
			if !reachable {
				// A rejected HTTP report must never advance the HMAC-sealed cursor.
				deadline := time.Now().Add(500 * time.Millisecond)
				for time.Now().Before(deadline) {
					snapshot, err := s.Audit.Snapshot()
					if err != nil {
						t.Fatal(err)
					}
					ack, err := s.readAck(snapshot)
					_ = snapshot.Close()
					if err != nil {
						t.Fatal(err)
					}
					if ack.Sequence != 1 {
						t.Fatalf("failed report advanced Guard cursor: %d", ack.Sequence)
					}
					time.Sleep(10 * time.Millisecond)
				}
			} else {
				deadline := time.Now().Add(time.Second)
				for {
					snapshot, err := s.Audit.Snapshot()
					if err != nil {
						t.Fatal(err)
					}
					ack, err := s.readAck(snapshot)
					_ = snapshot.Close()
					if err != nil {
						t.Fatal(err)
					}
					if ack.Sequence == 2 {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("manager ACK not sealed after prompt report")
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			exited <- nil
			got := <-result
			if got.err != nil || got.approved {
				t.Fatalf("late child exit accepted: %+v", got)
			}
		})
	}
}
