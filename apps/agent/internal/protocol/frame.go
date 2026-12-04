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
const MaxStreamBytes = 256 << 20
const ChunkBytes = 512 << 10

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

type PendingAudit struct {
	EventID    string         `json:"eventId"`
	EventType  string         `json:"eventType"`
	OccurredAt int64          `json:"occurredAt"`
	Detail     map[string]any `json:"detail"`
	Signature  string         `json:"signature"`
}
type Hello struct {
	T             string         `json:"t"`
	AgentID       string         `json:"agentId"`
	Hostname      string         `json:"hostname"`
	OSType        string         `json:"osType"`
	OSDistro      string         `json:"osDistro"`
	OSArch        string         `json:"osArch"`
	IPAddrs       []string       `json:"ipAddrs"`
	AgentVersion  string         `json:"agentVersion"`
	GuardEnabled  bool           `json:"guardEnabled"`
	BootID        string         `json:"bootId"`
	PendingAudits []PendingAudit `json:"pendingAudits"`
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
	T     string `json:"t"`
	ReqID string `json:"reqId"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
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
	DeviceSecret       string `json:"deviceSecret,omitempty"`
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
	case "welcome":
		out = &Welcome{}
		required = []string{"t", "agentId", "serverTime", "offlineExitEnabled"}
		optional = []string{"deviceSecret"}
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
	default:
		return nil, fmt.Errorf("unknown manager frame %q", tag.T)
	}
	fields, err := strictObjectFields(data, required, optional)
	if err != nil {
		return nil, err
	}
	if tag.T == "welcome" {
		if raw, ok := fields["deviceSecret"]; ok && bytes.Equal(bytes.TrimSpace(raw), []byte(`""`)) {
			return nil, errors.New("invalid deviceSecret")
		}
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
	default:
		return nil, errors.New("unsupported frame")
	}
}
func validateDown(frame any) error {
	switch f := frame.(type) {
	case *Welcome:
		if !validID(f.AgentID) || f.ServerTime < 0 {
			return errors.New("invalid welcome")
		}
		if f.DeviceSecret != "" {
			b, err := base64.StdEncoding.DecodeString(f.DeviceSecret)
			if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != f.DeviceSecret {
				return errors.New("invalid deviceSecret")
			}
		}
	case *SBOMCollect:
		if !validID(f.ReqID) || len(f.Scopes) == 0 || len(f.Scopes) > 5 {
			return errors.New("invalid sbom_collect")
		}
		allowed := map[string]bool{"os_pkg": true, "java_jar": true, "python_pip": true, "node_npm": true, "ports_procs": true}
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
		case "process_cmdlines", "service_version", "config_grep", "port_listen_check":
		default:
			return errors.New("unknown probeKey")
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
	default:
		return errors.New("unknown manager frame")
	}
	return nil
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
			if !validID(a.EventID) || !auditKinds[a.EventType] || !signaturePattern.MatchString(a.Signature) || a.OccurredAt < 0 || !validDetail(a.Detail) {
				return errors.New("invalid pending audit")
			}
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
