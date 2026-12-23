// Package protocol defines the bounded JSON frames exchanged with the manager.
// It has no network or execution authority.
package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"regexp"

	"github.com/google/uuid"
)

const MaxFrameBytes = 8 << 20

// Match the manager's Agent SBOM stream ceiling and the Agent's durable
// outbox entry budget. Oversize inventory must become a durable failed job,
// never an unacknowledgeable successful stream.
const MaxStreamBytes = 32 << 20
const ChunkBytes = 512 << 10
const MaxAuditBatchBytes = 1 << 20
const MaxAuditBatchEvents = 256

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)
var codePattern = regexp.MustCompile(`^[0-9]{8}$`)
var challengePattern = regexp.MustCompile(`^[A-Z0-9]{6}$`)
var signaturePattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var auditKinds = map[string]bool{
	"abnormal_exit_attempt": true, "guard_detected_kill": true, "abnormal_offline": true, "exit_code_wrong": true,
	"exit_authorized": true, "offline_exit_reported": true, "host_shutdown": true, "tamper_detected": true,
}

func validID(id string) bool             { return len(id) > 0 && len(id) <= 160 && idPattern.MatchString(id) }
func validString(s string, max int) bool { return len(s) > 0 && len(s) <= max }
func validCursor(cursor WalCursor) bool {
	return cursor.Sequence >= 0 && (cursor.Sequence == 0 && cursor.Signature == "" ||
		cursor.Sequence > 0 && signaturePattern.MatchString(cursor.Signature))
}

func NewReqID() string   { return uuid.NewString() }
func NewEventID() string { return uuid.NewString() }

func validDetail(detail map[string]any) bool {
	if detail == nil || len(detail) > 32 {
		return false
	}
	for key, value := range detail {
		if !validID(key) {
			return false
		}
		switch v := value.(type) {
		case nil, bool:
		case string:
			if len(v) > 2048 {
				return false
			}
		case float64:
			if math.IsInf(v, 0) || math.IsNaN(v) {
				return false
			}
		case int, int64, json.Number:
		default:
			return false
		}
	}
	return true
}

// Signed WAL details must round-trip identically through Go and JavaScript.
func validAuditDetail(detail map[string]any) bool {
	if !validDetail(detail) {
		return false
	}
	const maxSafe = int64(9007199254740991)
	for key, value := range detail {
		switch key {
		case "walSequence", "walSignature", "walPrevious", "reportSource":
			return false
		}
		switch number := value.(type) {
		case float32:
			if !math.IsInf(float64(number), 0) && !math.IsNaN(float64(number)) &&
				math.Trunc(float64(number)) == float64(number) && math.Abs(float64(number)) <= float64(maxSafe) {
				continue
			}
			return false
		case float64:
			if math.IsInf(number, 0) || math.IsNaN(number) || math.Trunc(number) != number || math.Abs(number) > float64(maxSafe) {
				return false
			}
		case int:
			if int64(number) > maxSafe || int64(number) < -maxSafe {
				return false
			}
		case int64:
			if number > maxSafe || number < -maxSafe {
				return false
			}
		case json.Number:
			parsed, err := number.Int64()
			if err != nil || parsed > maxSafe || parsed < -maxSafe {
				return false
			}
		}
	}
	return true
}

type PendingAudit struct {
	EventID    string         `json:"eventId"`
	EventType  string         `json:"eventType"`
	OccurredAt int64          `json:"occurredAt"`
	Detail     map[string]any `json:"detail"`
	Signature  string         `json:"signature"`
}
type HelloAuthProof struct {
	TS    int64  `json:"ts"`
	Nonce string `json:"nonce"`
	Sig   string `json:"sig"`
}
type Hello struct {
	T             string          `json:"t"`
	AgentID       string          `json:"agentId"`
	Hostname      string          `json:"hostname"`
	OSType        string          `json:"osType"`
	OSDistro      string          `json:"osDistro"`
	OSArch        string          `json:"osArch"`
	IPAddrs       []string        `json:"ipAddrs"`
	AgentVersion  string          `json:"agentVersion"`
	GuardEnabled  bool            `json:"guardEnabled"`
	BootID        string          `json:"bootId"`
	PendingAudits []PendingAudit  `json:"pendingAudits"`
	AuthProof     *HelloAuthProof `json:"authProof,omitempty"`
	SyncVersion   int             `json:"syncVersion,omitempty"`
	WalTip        *WalCursor      `json:"walTip,omitempty"`
}
type WalCursor struct {
	Sequence  int    `json:"sequence"`
	Signature string `json:"signature"`
}
type AuditBatch struct {
	T             string         `json:"t"`
	StartSequence int            `json:"startSequence"`
	Previous      string         `json:"previous"`
	Events        []PendingAudit `json:"events"`
}
type AuditAck struct {
	T string `json:"t"`
	WalCursor
}
type HB struct {
	T          string  `json:"t"`
	GuardAlive bool    `json:"guardAlive"`
	CPUPct     float64 `json:"cpuPct"`
	MemMB      float64 `json:"memMb"`
	TS         int64   `json:"ts"`
}
type SBOMReport struct {
	T          string `json:"t"`
	ReqID      string `json:"reqId"`
	TotalBytes int    `json:"totalBytes"`
}
type Data struct {
	T     string `json:"t"`
	ReqID string `json:"reqId"`
	Seq   int    `json:"seq"`
	B64   string `json:"b64"`
	Done  bool   `json:"done"`
}
type Result struct {
	T       string `json:"t"`
	ReqID   string `json:"reqId"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	JobKind string `json:"jobKind,omitempty"`
}
type ExitVerify struct {
	T         string `json:"t"`
	ReqID     string `json:"reqId"`
	AuthID    string `json:"authId,omitempty"`
	Code      string `json:"code"`
	Mode      string `json:"mode"`
	Challenge string `json:"challenge,omitempty"`
}
type Alert struct {
	T              string         `json:"t"`
	EventID        string         `json:"eventId"`
	SignalOrAction string         `json:"signalOrAction"`
	ActorUser      string         `json:"actorUser"`
	OccurredAt     int64          `json:"occurredAt"`
	Detail         map[string]any `json:"detail"`
}

type Welcome struct {
	T                  string `json:"t"`
	AgentID            string `json:"agentId"`
	ServerTime         int64  `json:"serverTime"`
	OfflineExitEnabled bool   `json:"offlineExitEnabled"`
}
type SBOMCollect struct {
	T      string   `json:"t"`
	ReqID  string   `json:"reqId"`
	Scopes []string `json:"scopes"`
}
type ReadOnlyProbe struct {
	T         string         `json:"t"`
	ReqID     string         `json:"reqId"`
	ProbeKey  string         `json:"probeKey"`
	Params    map[string]any `json:"params"`
	TimeoutMS int            `json:"timeoutMs"`
}
type ExitGrantNotice struct {
	T         string `json:"t"`
	AuthID    string `json:"authId"`
	ExpiresAt int64  `json:"expiresAt"`
}
type ExitPermit struct {
	AgentID   string `json:"agentId"`
	AuthID    string `json:"authId"`
	ExpiresAt int64  `json:"expiresAt"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}
type ExitApproved struct {
	T          string     `json:"t"`
	ReqID      string     `json:"reqId"`
	ExitPermit ExitPermit `json:"exitPermit"`
}
type ExitDenied struct {
	T           string `json:"t"`
	ReqID       string `json:"reqId"`
	Reason      string `json:"reason"`
	LockedUntil *int64 `json:"lockedUntil,omitempty"`
}
type JobAck struct {
	T      string `json:"t"`
	ReqID  string `json:"reqId"`
	SHA256 string `json:"sha256"`
	Status string `json:"status"`
}

// strictObjectFields mirrors z.strictObject: unknown, missing, and null
// properties are rejected before decoding zero-valued Go scalar fields.
func strictObjectFields(data []byte, required, optional []string) (map[string]json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
		return nil, errors.New("frame must be a JSON object")
	}
	allowed := make(map[string]bool, len(required)+len(optional))
	for _, key := range required {
		allowed[key] = true
		if _, ok := fields[key]; !ok {
			return nil, fmt.Errorf("missing frame field %q", key)
		}
	}
	for _, key := range optional {
		allowed[key] = true
	}
	for key, value := range fields {
		if !allowed[key] || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return nil, fmt.Errorf("invalid frame field %q", key)
		}
	}
	return fields, nil
}

func DecodeDown(data []byte) (any, error) {
	if len(data) > MaxFrameBytes {
		return nil, errors.New("agent frame exceeds 8 MiB")
	}
	var tag struct {
		T string `json:"t"`
	}
	if err := json.Unmarshal(data, &tag); err != nil {
		return nil, err
	}
	var out any
	var required, optional []string
	switch tag.T {
	case "audit_ack":
		out = &AuditAck{}
		required = []string{"t", "sequence", "signature"}
	case "welcome":
		out = &Welcome{}
		required = []string{"t", "agentId", "serverTime", "offlineExitEnabled"}
	case "sbom_collect":
		out = &SBOMCollect{}
		required = []string{"t", "reqId", "scopes"}
	case "readonly_probe":
		out = &ReadOnlyProbe{}
		required = []string{"t", "reqId", "probeKey", "params", "timeoutMs"}
	case "exit_grant_notice":
		out = &ExitGrantNotice{}
		required = []string{"t", "authId", "expiresAt"}
	case "exit_approved":
		out = &ExitApproved{}
		required = []string{"t", "reqId", "exitPermit"}
	case "exit_denied":
		out = &ExitDenied{}
		required = []string{"t", "reqId", "reason"}
		optional = []string{"lockedUntil"}
	case "job_ack":
		out = &JobAck{}
		required = []string{"t", "reqId", "sha256", "status"}
	default:
		return nil, fmt.Errorf("unknown manager frame %q", tag.T)
	}
	fields, err := strictObjectFields(data, required, optional)
	if err != nil {
		return nil, err
	}
	if tag.T == "exit_approved" {
		if _, err := strictObjectFields(fields["exitPermit"], []string{"agentId", "authId", "expiresAt", "nonce", "signature"}, nil); err != nil {
			return nil, err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("trailing frame content")
	}
	if err := validateDown(out); err != nil {
		return nil, err
	}
	switch v := out.(type) {
	case *AuditAck:
		return *v, nil
	case *Welcome:
		return *v, nil
	case *SBOMCollect:
		return *v, nil
	case *ReadOnlyProbe:
		return *v, nil
	case *ExitGrantNotice:
		return *v, nil
	case *ExitApproved:
		return *v, nil
	case *ExitDenied:
		return *v, nil
	case *JobAck:
		return *v, nil
	default:
		return nil, errors.New("unsupported frame")
	}
}
func validateDown(frame any) error {
	switch f := frame.(type) {
	case *AuditAck:
		if f.T != "audit_ack" || !validCursor(f.WalCursor) {
			return errors.New("invalid audit_ack")
		}
	case *Welcome:
		if !validID(f.AgentID) || f.ServerTime < 0 {
			return errors.New("invalid welcome")
		}
	case *SBOMCollect:
		if !validID(f.ReqID) || len(f.Scopes) == 0 || len(f.Scopes) > 8 {
			return errors.New("invalid sbom_collect")
		}
		allowed := map[string]bool{
			"os_pkg":             true,
			"middleware_runtime": true,
			"java_jar":           true,
			"python_pip":         true,
			"node_npm":           true,
			"web_frameworks":     true,
			"os_config":          true,
			"ports_procs":        true,
		}
		seen := map[string]bool{}
		for _, s := range f.Scopes {
			if !allowed[s] || seen[s] {
				return errors.New("invalid scope")
			}
			seen[s] = true
		}
	case *ReadOnlyProbe:
		if !validID(f.ReqID) || !validDetail(f.Params) || f.TimeoutMS < 1 || f.TimeoutMS > 300000 {
			return errors.New("invalid readonly_probe")
		}
		switch f.ProbeKey {
		case "process_cmdlines", "service_version", "config_grep", "port_listen_check",
			"software_inventory_search", "config_audit", "file_indicator_check", "readonly_command":
		default:
			return errors.New("unknown probeKey")
		}
		if f.ProbeKey == "readonly_command" && !validReadOnlyCommandParams(f.Params) {
			return errors.New("invalid readonly_command parameters")
		}
	case *ExitGrantNotice:
		if !validID(f.AuthID) || f.ExpiresAt < 0 {
			return errors.New("invalid exit_grant_notice")
		}
	case *ExitApproved:
		p := f.ExitPermit
		if !validID(f.ReqID) || !validID(p.AgentID) || !validID(p.AuthID) || p.ExpiresAt < 0 || !validID(p.Nonce) || !signaturePattern.MatchString(p.Signature) {
			return errors.New("invalid exit_approved")
		}
	case *ExitDenied:
		if !validID(f.ReqID) || !validString(f.Reason, 2048) || f.LockedUntil != nil && *f.LockedUntil < 0 {
			return errors.New("invalid exit_denied")
		}
	case *JobAck:
		if f.T != "job_ack" || !validID(f.ReqID) {
			return errors.New("invalid job_ack")
		}
		if f.SHA256 != "" && !signaturePattern.MatchString(f.SHA256) {
			return errors.New("invalid job_ack sha256")
		}
		switch f.Status {
		case "accepted", "duplicate", "rejected":
		default:
			return errors.New("invalid job_ack status")
		}
	default:
		return errors.New("unknown manager frame")
	}
	return nil
}

func validReadOnlyCommandParams(params map[string]any) bool {
	commandID, ok := params["commandId"].(string)
	if !ok {
		return false
	}
	subject, ok := params["subject"].(string)
	if !ok || !validString(subject, 512) {
		return false
	}
	switch commandID {
	case "package_version":
		return len(params) == 2
	case "file_grep":
		if len(params) < 3 || len(params) > 4 {
			return false
		}
		pattern, ok := params["pattern"].(string)
		if !ok || !validString(pattern, 128) {
			return false
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return false
		}
		if rawExpect, present := params["expect"]; present {
			expect, ok := rawExpect.(string)
			if !ok || (expect != "must_match" && expect != "must_not_match" && expect != "report_only") {
				return false
			}
		}
		for key := range params {
			if key != "commandId" && key != "subject" && key != "pattern" && key != "expect" {
				return false
			}
		}
		return true
	default:
		return false
	}
}
func EncodeUp(frame any) ([]byte, error) {
	if err := validateUp(frame); err != nil {
		return nil, err
	}
	b, err := json.Marshal(frame)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxFrameBytes {
		return nil, errors.New("agent frame exceeds 8 MiB")
	}
	return b, nil
}
func validateUp(frame any) error {
	switch f := frame.(type) {
	case Hello:
		if f.T != "hello" || !validID(f.AgentID) || !validString(f.Hostname, 256) || !validString(f.OSDistro, 256) || !validString(f.AgentVersion, 256) || !validID(f.BootID) || f.IPAddrs == nil || f.PendingAudits == nil || len(f.IPAddrs) > 128 || len(f.PendingAudits) > 1024 {
			return errors.New("invalid hello")
		}
		switch f.OSType {
		case "windows", "linux", "kylinos":
		default:
			return errors.New("invalid osType")
		}
		switch f.OSArch {
		case "amd64", "arm64":
		default:
			return errors.New("invalid osArch")
		}
		for _, addr := range f.IPAddrs {
			if net.ParseIP(addr) == nil {
				return errors.New("invalid hello IP address")
			}
		}
		for _, a := range f.PendingAudits {
			if !validID(a.EventID) || !auditKinds[a.EventType] || !signaturePattern.MatchString(a.Signature) || a.OccurredAt < 0 || !validAuditDetail(a.Detail) {
				return errors.New("invalid pending audit")
			}
		}
		if f.AuthProof != nil {
			if f.AuthProof.TS < 0 || !validID(f.AuthProof.Nonce) || !signaturePattern.MatchString(f.AuthProof.Sig) {
				return errors.New("invalid hello authProof")
			}
		}
		if f.SyncVersion == 2 {
			if f.WalTip == nil || !validCursor(*f.WalTip) || len(f.PendingAudits) != 0 || f.AuthProof == nil {
				return errors.New("invalid v2 hello")
			}
		} else if f.SyncVersion != 0 || f.WalTip != nil {
			return errors.New("invalid hello sync version")
		}
	case AuditBatch:
		if f.T != "audit_batch" || f.StartSequence < 1 ||
			(f.StartSequence == 1) != (f.Previous == "") ||
			(f.Previous != "" && !signaturePattern.MatchString(f.Previous)) ||
			len(f.Events) < 1 || len(f.Events) > MaxAuditBatchEvents {
			return errors.New("invalid audit_batch")
		}
		for _, event := range f.Events {
			if !validID(event.EventID) || !auditKinds[event.EventType] || event.OccurredAt < 0 ||
				!validAuditDetail(event.Detail) || !signaturePattern.MatchString(event.Signature) {
				return errors.New("invalid audit batch event")
			}
		}
		encoded, err := json.Marshal(f)
		if err != nil || len(encoded) > MaxAuditBatchBytes {
			return errors.New("audit batch exceeds byte limit")
		}
	case HB:
		if f.T != "hb" || !f.GuardAlive || math.IsNaN(f.CPUPct) || math.IsInf(f.CPUPct, 0) || f.CPUPct < 0 || f.CPUPct > 100 || math.IsNaN(f.MemMB) || math.IsInf(f.MemMB, 0) || f.MemMB < 0 || f.TS < 0 {
			return errors.New("invalid heartbeat")
		}
	case SBOMReport:
		if f.T != "sbom_report" || !validID(f.ReqID) || f.TotalBytes < 0 || f.TotalBytes > MaxStreamBytes {
			return errors.New("invalid sbom_report")
		}
	case Data:
		if f.T != "data" || !validID(f.ReqID) || f.Seq < 0 || len(f.B64) > MaxFrameBytes {
			return errors.New("invalid data")
		}
		b, err := base64.StdEncoding.DecodeString(f.B64)
		if err != nil || base64.StdEncoding.EncodeToString(b) != f.B64 {
			return errors.New("invalid base64")
		}
	case Result:
		if f.T != "result" || !validID(f.ReqID) || f.OK && f.Error != "" || len(f.Error) > 2048 {
			return errors.New("invalid result")
		}
		if f.SHA256 != "" && (!f.OK || !signaturePattern.MatchString(f.SHA256)) {
			return errors.New("invalid result sha256")
		}
		if f.JobKind != "" && f.JobKind != "sbom" && f.JobKind != "probe" {
			return errors.New("invalid result jobKind")
		}
	case ExitVerify:
		if f.T != "exit_verify" || !validID(f.ReqID) || f.AuthID != "" && !validID(f.AuthID) || !codePattern.MatchString(f.Code) {
			return errors.New("invalid exit_verify")
		}
		if f.Mode == "online" && f.Challenge == "" {
		} else if f.Mode == "offline_challenge" && challengePattern.MatchString(f.Challenge) {
		} else {
			return errors.New("invalid exit mode or challenge")
		}
	case Alert:
		if (f.T != "guard_alert" && f.T != "abnormal_exit_attempt") || !validID(f.EventID) || !validString(f.SignalOrAction, 256) || !validString(f.ActorUser, 256) || f.OccurredAt < 0 || !validDetail(f.Detail) {
			return errors.New("invalid alert")
		}
	default:
		return errors.New("unsupported agent frame")
	}
	return nil
}
