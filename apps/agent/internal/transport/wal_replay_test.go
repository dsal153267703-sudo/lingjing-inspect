package transport

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"sentinel-inspect/agent/internal/config"
	"sentinel-inspect/agent/internal/protocol"
)

type fixtureAuditSnapshot struct{ events []protocol.PendingAudit }

func (s *fixtureAuditSnapshot) Count() int { return len(s.events) }
func (s *fixtureAuditSnapshot) Signature() string {
	if len(s.events) == 0 {
		return ""
	}
	return s.events[len(s.events)-1].Signature
}
func (s *fixtureAuditSnapshot) Batch(after, maxEvents, _ int) ([]protocol.PendingAudit, error) {
	return s.events[after:min(after+maxEvents, len(s.events))], nil
}
func (s *fixtureAuditSnapshot) Close() error { return nil }

func TestV2WALReplayResumesFromAcknowledgedCursor(t *testing.T) {
	const count = 1025
	events := make([]protocol.PendingAudit, 0, count)
	for n := 1; n <= count; n++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("event-%d", n)))
		events = append(events, protocol.PendingAudit{
			EventID: fmt.Sprintf("event-%d", n), EventType: "host_shutdown",
			OccurredAt: int64(1700000000000 + n), Detail: map[string]any{"action": "fixture"},
			Signature: hex.EncodeToString(sum[:]),
		})
	}
	var connections atomic.Int32
	var accepted atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		attempt := connections.Add(1)
		_, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		var hello protocol.Hello
		if err := json.Unmarshal(data, &hello); err != nil || hello.SyncVersion != 2 ||
			hello.WalTip == nil || hello.WalTip.Sequence != count || len(hello.PendingAudits) != 0 {
			t.Errorf("invalid v2 hello: %v", err)
			return
		}
		cursor := protocol.WalCursor{}
		if attempt == 2 {
			cursor = protocol.WalCursor{Sequence: 256, Signature: events[255].Signature}
		}
		if err := ws.WriteJSON(protocol.AuditAck{T: "audit_ack", WalCursor: cursor}); err != nil {
			return
		}
		for cursor.Sequence < count {
			_, data, err = ws.ReadMessage()
			if err != nil {
				return
			}
			var batch protocol.AuditBatch
			if err := json.Unmarshal(data, &batch); err != nil || batch.T != "audit_batch" ||
				batch.StartSequence != cursor.Sequence+1 || len(batch.Events) == 0 ||
				len(batch.Events) > protocol.MaxAuditBatchEvents || len(data) > protocol.MaxAuditBatchBytes {
				t.Errorf("invalid bounded WAL batch: %v", err)
				return
			}
			if cursor.Sequence > 0 && batch.Previous != cursor.Signature {
				t.Error("batch predecessor mismatch")
				return
			}
			cursor.Sequence += len(batch.Events)
			cursor.Signature = batch.Events[len(batch.Events)-1].Signature
			accepted.Add(int32(len(batch.Events)))
			if err := ws.WriteJSON(protocol.AuditAck{T: "audit_ack", WalCursor: cursor}); err != nil {
				return
			}
			if attempt == 1 {
				return // ACK was durably accepted but the connection died before welcome.
			}
		}
		if err := ws.WriteJSON(protocol.Welcome{
			T: "welcome", AgentID: "agent-a", ServerTime: 1, OfflineExitEnabled: true,
		}); err != nil {
			return
		}
		_, _, _ = ws.ReadMessage() // heartbeat or ping proves session reached normal transport.
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	makeHello := func() (protocol.Hello, error) {
		return protocol.Hello{
			T: "hello", AgentID: "agent-a", Hostname: "fixture", OSType: "linux",
			OSDistro: "Linux", OSArch: "amd64", IPAddrs: []string{}, AgentVersion: "1",
			BootID: "boot-a", PendingAudits: []protocol.PendingAudit{}, SyncVersion: 2,
			WalTip:    &protocol.WalCursor{Sequence: count, Signature: events[count-1].Signature},
			AuthProof: &protocol.HelloAuthProof{TS: time.Now().UnixMilli(), Nonce: "nonce", Sig: strings.Repeat("a", 64)},
		}, nil
	}
	c := Client{
		URL:   "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/agent",
		Token: "fixture-token", CertPin: config.Fingerprint(srv.Certificate().Raw),
		RootCAs: roots, Hello: makeHello,
		AuditSnapshot:     func() (AuditSnapshot, error) { return &fixtureAuditSnapshot{events: events}, nil },
		HeartbeatInterval: 20 * time.Millisecond,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := c.RunOnce(ctx); err == nil {
		t.Fatal("first intentionally interrupted replay did not fail")
	}
	_ = c.RunOnce(ctx)
	if connections.Load() != 2 || accepted.Load() != count {
		t.Fatalf("replay was lost or duplicated: connections=%d accepted=%d", connections.Load(), accepted.Load())
	}
}
