package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
)

func sameJSON(a, b []byte) bool {
	var left, right any
	return json.Unmarshal(a, &left) == nil && json.Unmarshal(b, &right) == nil && reflect.DeepEqual(left, right)
}

// This fixture is also parsed by the server-side Zod test, so its JSON is a
// cross-language contract rather than a Go-only struct smoke test.
func TestSharedWireFixtures(t *testing.T) {
	data, err := os.ReadFile("testdata/valid-frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures struct {
		Up   []json.RawMessage `json:"up"`
		Down []json.RawMessage `json:"down"`
	}
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	if len(fixtures.Up) != 10 || len(fixtures.Down) != 7 {
		t.Fatalf("unexpected fixture count: up=%d down=%d", len(fixtures.Up), len(fixtures.Down))
	}
	for _, raw := range fixtures.Up {
		var tag struct {
			T string `json:"t"`
		}
		if err := json.Unmarshal(raw, &tag); err != nil {
			t.Fatal(err)
		}
		var frame any
		switch tag.T {
		case "hello":
			frame = Hello{}
		case "hb":
			frame = HB{}
		case "sbom_report":
			frame = SBOMReport{}
		case "data":
			frame = Data{}
		case "result":
			frame = Result{}
		case "exit_verify":
			frame = ExitVerify{}
		case "abnormal_exit_attempt", "guard_alert":
			frame = Alert{}
		default:
			t.Fatalf("unknown up fixture %q", tag.T)
		}
		// Decode into the concrete type before encoding, without accepting a
		// generic map that would bypass the Go protocol validation switch.
		switch frame.(type) {
		case Hello:
			var value Hello
			err = json.Unmarshal(raw, &value)
			frame = value
		case HB:
			var value HB
			err = json.Unmarshal(raw, &value)
			frame = value
		case SBOMReport:
			var value SBOMReport
			err = json.Unmarshal(raw, &value)
			frame = value
		case Data:
			var value Data
			err = json.Unmarshal(raw, &value)
			frame = value
		case Result:
			var value Result
			err = json.Unmarshal(raw, &value)
			frame = value
		case ExitVerify:
			var value ExitVerify
			err = json.Unmarshal(raw, &value)
			frame = value
		case Alert:
			var value Alert
			err = json.Unmarshal(raw, &value)
			frame = value
		}
		if err != nil {
			t.Fatalf("decode up %q: %v", tag.T, err)
		}
		encoded, err := EncodeUp(frame)
		if err != nil || !sameJSON(raw, encoded) {
			t.Fatalf("up %q mismatch: %s error=%v", tag.T, encoded, err)
		}
	}
	for _, raw := range fixtures.Down {
		frame, err := DecodeDown(raw)
		if err != nil {
			t.Fatalf("decode down %s: %v", raw, err)
		}
		encoded, err := json.Marshal(frame)
		if err != nil || !sameJSON(raw, encoded) {
			t.Fatalf("down mismatch: %s error=%v", encoded, err)
		}
	}
}

func TestSignedWALDetailRejectsDecimalsAndReservedMetadata(t *testing.T) {
	base := Hello{T: "hello", AgentID: "agent-a", Hostname: "host-a", OSType: "linux", OSDistro: "Linux", OSArch: "amd64", IPAddrs: []string{}, AgentVersion: "1", BootID: "boot-a", PendingAudits: []PendingAudit{{EventID: "event-a", EventType: "host_shutdown", OccurredAt: 1, Signature: strings.Repeat("a", 64)}}}
	for name, detail := range map[string]map[string]any{
		"decimal":      {"ratio": 1.5},
		"walSequence":  {"walSequence": 1},
		"walSignature": {"walSignature": "x"},
		"walPrevious":  {"walPrevious": "x"},
		"reportSource": {"reportSource": "x"},
	} {
		t.Run(name, func(t *testing.T) {
			base.PendingAudits[0].Detail = detail
			if _, err := EncodeUp(base); err == nil {
				t.Fatal("signed WAL detail was accepted")
			}
		})
	}
	base.PendingAudits[0].Detail = map[string]any{"count": float64(2)}
	if _, err := EncodeUp(base); err != nil {
		t.Fatalf("decoded integral JSON number rejected: %v", err)
	}
}

func TestRealAuditWALProjectsOnlyStrictPendingFields(t *testing.T) {
	log, err := auditlog.Open(filepath.Join(t.TempDir(), "audit.wal"), "agent-a", bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if _, err := log.Append("guard_detected_kill", map[string]any{"signal": "SIGKILL", "exitCode": 9}, time.UnixMilli(1700000000000)); err != nil {
		t.Fatal(err)
	}
	pending, err := log.Pending(1024)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending WAL event: count=%d error=%v", len(pending), err)
	}
	event := pending[0]
	hello := Hello{
		T: "hello", AgentID: "agent-a", Hostname: "host-a", OSType: "linux", OSDistro: "KylinOS V10",
		OSArch: "amd64", IPAddrs: []string{"127.0.0.1"}, AgentVersion: "1.0.0", GuardEnabled: true,
		BootID: "boot-1", PendingAudits: []PendingAudit{{
			EventID: event.EventID, EventType: event.EventType, OccurredAt: event.OccurredAt,
			Detail: event.Detail, Signature: event.Signature,
		}},
	}
	wire, err := EncodeUp(hello)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		PendingAudits []map[string]json.RawMessage `json:"pendingAudits"`
	}
	if err := json.Unmarshal(wire, &decoded); err != nil || len(decoded.PendingAudits) != 1 {
		t.Fatalf("hello JSON: %s error=%v", wire, err)
	}
	fields := decoded.PendingAudits[0]
	if len(fields) != 5 {
		t.Fatalf("audit projection leaked WAL metadata: %s", wire)
	}
	for _, key := range []string{"eventId", "eventType", "occurredAt", "detail", "signature"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("missing %s in %s", key, wire)
		}
	}
}

func TestFrameShapesAndDirections(t *testing.T) {
	for _, raw := range []string{
		`{"t":"welcome","agentId":"a","serverTime":1,"offlineExitEnabled":true}`,
		`{"t":"sbom_collect","reqId":"q","scopes":["os_pkg","node_npm"]}`,
		`{"t":"readonly_probe","reqId":"q","probeKey":"service_version","params":{"service":"sshd"},"timeoutMs":1000}`,
		`{"t":"exit_grant_notice","authId":"auth","expiresAt":12}`,
		`{"t":"exit_approved","reqId":"q","exitPermit":{"agentId":"a","authId":"auth","expiresAt":12,"nonce":"n","signature":"` + strings.Repeat("0", 64) + `"}}`,
		`{"t":"exit_denied","reqId":"q","reason":"expired","lockedUntil":12}`,
	} {
		f, err := DecodeDown([]byte(raw))
		if err != nil {
			t.Fatalf("frame %q: %v", raw, err)
		}
		if f == nil {
			t.Fatalf("nil frame: %s", raw)
		}
	}
	for _, raw := range []string{
		`{"t":"check_exec","reqId":"q","checkType":"file_read","payload":{"templateId":"/etc/passwd"},"timeoutMs":1000}`,
		`{"t":"readonly_probe","reqId":"q","probeKey":"shell_exec","params":{},"timeoutMs":1000}`,
		`{"t":"readonly_probe","reqId":"q","probeKey":"service_version","params":{"command":"sh -c x"},"timeoutMs":1000,"payload":{"templateId":"os-release"}}`,
		`{"t":"readonly_probe","reqId":"q","probeKey":"service_version","timeoutMs":1000}`,
		`{"t":"readonly_probe","reqId":"q","probeKey":"service_version","params":{"nested":{"command":"sh"}},"timeoutMs":1000}`,
		`{"t":"exit_grant_notice","authId":"a","expiresAt":12,"approvedBy":"tester","reason":"fixture","code":"12345678"}`,
		`{"t":"exit_grant_notice","authId":"a"}`,
		`{"t":"sbom_collect","reqId":"q","scopes":["os_pkg","os_pkg"]}`,
		`{"t":"welcome","agentId":"a","serverTime":1,"offlineExitEnabled":false,"deviceSecret":"no"}`,
		`{"t":"welcome","agentId":"a","serverTime":1,"offlineExitEnabled":false,"deviceSecret":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x62}, 32)) + `"}`,
		`{"t":"welcome","agentId":"a","serverTime":1}`,
		`{"t":"welcome","agentId":"a","serverTime":1,"offlineExitEnabled":false,"deviceSecret":""}`,
		`{"t":"exit_approved","reqId":"q","exitPermit":{"agentId":"a","authId":"auth","nonce":"n","signature":"` + strings.Repeat("0", 64) + `"}}`,
		`{"t":"exit_denied","reqId":"q","reason":"locked","lockedUntil":null}`,
		`{"t":"data","reqId":"q","seq":0,"b64":"AA==","done":true}`,
		`{}`,
	} {
		if f, err := DecodeDown([]byte(raw)); err == nil {
			t.Fatalf("accepted %q: %#v", raw, f)
		}
	}
	if _, err := DecodeDown([]byte(strings.Repeat(" ", MaxFrameBytes) + `{}`)); err == nil {
		t.Fatal("oversize accepted")
	}
}

func TestUpstreamCodecLimitsAndCompatibility(t *testing.T) {
	hello := Hello{T: "hello", AgentID: "a", Hostname: "fixture", OSType: "linux", OSDistro: "Kylin", OSArch: "amd64", IPAddrs: []string{"127.0.0.1"}, AgentVersion: "1", GuardEnabled: true, BootID: "boot-1", PendingAudits: []PendingAudit{}}
	b, err := EncodeUp(hello)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["t"] != "hello" || decoded["agentId"] != "a" || decoded["pendingAudits"] == nil {
		t.Fatalf("wrong wire shape: %s", b)
	}
	for _, f := range []any{HB{T: "hb", GuardAlive: true, CPUPct: 2, MemMB: 16, TS: 1}, SBOMReport{T: "sbom_report", ReqID: "q", TotalBytes: 1}, Data{T: "data", ReqID: "q", Seq: 0, B64: base64.StdEncoding.EncodeToString([]byte("x")), Done: true}, Result{T: "result", ReqID: "q", OK: true}, ExitVerify{T: "exit_verify", ReqID: "q", Code: "01234567", Mode: "offline_challenge", Challenge: "A7K9P2"}} {
		if _, err := EncodeUp(f); err != nil {
			t.Fatalf("%T: %v", f, err)
		}
	}
	for _, f := range []any{Data{T: "data", ReqID: "q", Seq: 0, B64: "A===", Done: true}, SBOMReport{T: "sbom_report", ReqID: "q", TotalBytes: MaxStreamBytes + 1}, Result{T: "result", ReqID: "q", OK: true, Error: "secret"}, ExitVerify{T: "exit_verify", ReqID: "q", Code: "01234567", Mode: "offline_challenge", Challenge: "a7k9p2"}} {
		if b, err := EncodeUp(f); err == nil {
			t.Fatalf("accepted %T: %s", f, b)
		}
	}
}

func TestSBOMStreamBudgetMatchesManagerAndRejectsOverflow(t *testing.T) {
	if MaxStreamBytes != 32<<20 {
		t.Fatalf("Agent stream budget %d no longer matches manager SBOM limit", MaxStreamBytes)
	}
	if _, err := EncodeUp(SBOMReport{T: "sbom_report", ReqID: "boundary", TotalBytes: MaxStreamBytes}); err != nil {
		t.Fatalf("rejected exact manager SBOM boundary: %v", err)
	}
	if _, err := EncodeUp(SBOMReport{T: "sbom_report", ReqID: "overflow", TotalBytes: MaxStreamBytes + 1}); err == nil {
		t.Fatal("accepted SBOM report exceeding manager stream budget")
	}
}
