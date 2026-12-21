// Package exitauth implements bounded, device-bound exit authorizations. It
// neither installs services nor controls processes; callers decide whether a
// successfully consumed permit should initiate a graceful shutdown.
package exitauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sync"
	"time"

	"sentinel-inspect/agent/internal/auditlog"
)

const (
	windowSeconds     = 300
	maximumFailures   = 5
	challengeLifetime = 10 * time.Minute
)

var (
	ErrLocked        = errors.New("offline exit locked after five failures")
	ErrInvalidCode   = errors.New("invalid offline exit code")
	ErrReplay        = errors.New("challenge or permit already used")
	ErrChallenge     = errors.New("no active, unexpired challenge")
	idPattern        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$`)
	challengePattern = regexp.MustCompile(`^[A-Z0-9]{6}$`)
	codePattern      = regexp.MustCompile(`^[0-9]{8}$`)
	noncePattern     = regexp.MustCompile(`^[a-f0-9]{32}$`)
	signaturePattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// ExitPermit has exactly the JSON fields in apps/server/src/endpoint/agent-protocol.ts.
type ExitPermit struct {
	AgentID   string `json:"agentId"`
	AuthID    string `json:"authId"`
	ExpiresAt int64  `json:"expiresAt"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

func signPermitHmac(secret []byte, p ExitPermit) []byte {
	h := hmac.New(sha256.New, secret)
	fmt.Fprintf(h, "EXIT_PERMIT|%s|%s|%d|%s", p.AgentID, p.AuthID, p.ExpiresAt, p.Nonce)
	return h.Sum(nil)
}

// IssuePermit binds a short-lived authorization to one device and one
// challenge/auth ID. The caller must have independently approved the exit.
func IssuePermit(secret []byte, agentID, authID string, expiry time.Time) (ExitPermit, error) {
	if len(secret) != 32 || !idPattern.MatchString(agentID) || !idPattern.MatchString(authID) || expiry.UnixMilli() <= 0 {
		return ExitPermit{}, errors.New("invalid permit input")
	}
	var nonce [16]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return ExitPermit{}, err
	}
	p := ExitPermit{AgentID: agentID, AuthID: authID, ExpiresAt: expiry.UnixMilli(), Nonce: hex.EncodeToString(nonce[:])}
	p.Signature = hex.EncodeToString(signPermitHmac(secret, p))
	return p, nil
}

// VerifyPermit checks shape, device binding, HMAC and expiry. It does not
// consume a permit; use PermitVerifier.Consume for durable one-time use.
func VerifyPermit(secret []byte, p ExitPermit, agentID string, now time.Time) error {
	if len(secret) != 32 {
		return errors.New("invalid permit key")
	}
	if err := ValidatePermitShape(p, agentID, now); err != nil {
		return err
	}
	provided, _ := hex.DecodeString(p.Signature)
	if !hmac.Equal(provided, signPermitHmac(secret, p)) {
		return errors.New("invalid permit signature")
	}
	return nil
}

// ValidatePermitShape is safe for the less-privileged Agent: it checks only
// wire format, binding and expiry. The Guard alone authenticates the signature
// with its separate key and consumes the one-time permit in its private WAL.
func ValidatePermitShape(p ExitPermit, agentID string, now time.Time) error {
	if !idPattern.MatchString(agentID) || p.AgentID != agentID || !idPattern.MatchString(p.AuthID) ||
		!noncePattern.MatchString(p.Nonce) || !signaturePattern.MatchString(p.Signature) || p.ExpiresAt <= 0 {
		return errors.New("invalid permit")
	}
	if now.UnixMilli() > p.ExpiresAt {
		return errors.New("permit expired")
	}
	return nil
}

type PermitVerifier struct {
	mu      sync.Mutex
	agentID string
	key     []byte
	log     *auditlog.Log
	bootID  string
	used    map[string]bool
}

func NewPermitVerifier(agentID string, secret []byte, log *auditlog.Log, bootID ...string) (*PermitVerifier, error) {
	if !idPattern.MatchString(agentID) || len(secret) != 32 || log == nil {
		return nil, errors.New("invalid permit verifier")
	}
	events, err := log.Events()
	if err != nil {
		return nil, err
	}
	v := &PermitVerifier{agentID: agentID, key: append([]byte(nil), secret...), log: log, used: make(map[string]bool)}
	if len(bootID) > 1 || (len(bootID) == 1 && !idPattern.MatchString(bootID[0])) {
		return nil, errors.New("invalid Guard boot identity")
	}
	if len(bootID) == 1 {
		v.bootID = bootID[0]
	}
	for _, event := range events {
		if event.EventType == "exit_authorized" {
			if nonce, ok := event.Detail["permitNonce"].(string); ok && noncePattern.MatchString(nonce) {
				v.used[nonce] = true
			}
		}
	}
	return v, nil
}

func (v *PermitVerifier) Consume(p ExitPermit, now time.Time, guardSessionNonce ...string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(guardSessionNonce) > 1 || (len(guardSessionNonce) == 1 && guardSessionNonce[0] != "" && !noncePattern.MatchString(guardSessionNonce[0])) {
		return errors.New("invalid Guard session nonce")
	}
	if err := VerifyPermit(v.key, p, v.agentID, now); err != nil {
		return err
	}
	if v.used[p.Nonce] {
		return ErrReplay
	}
	detail := map[string]any{"source": "guard", "authId": p.AuthID, "permitNonce": p.Nonce}
	if v.bootID != "" {
		detail["bootId"] = v.bootID
	}
	if len(guardSessionNonce) == 1 && guardSessionNonce[0] != "" {
		detail["guardSessionNonce"] = guardSessionNonce[0]
	}
	_, err := v.log.Append("exit_authorized", detail, now)
	if err != nil {
		return err
	}
	v.used[p.Nonce] = true
	return nil
}

func (v *PermitVerifier) Close() { v.mu.Lock(); defer v.mu.Unlock(); clear(v.key) }

// OfflineCode computes the exact HMAC-SHA256 input from the specification,
// followed by RFC-4226 dynamic truncation and eight decimal digits.
func OfflineCode(secret []byte, agentID, challenge string, window int64) (string, error) {
	if len(secret) != 32 || !idPattern.MatchString(agentID) || !challengePattern.MatchString(challenge) || window < 0 {
		return "", errors.New("invalid offline challenge input")
	}
	h := hmac.New(sha256.New, secret)
	fmt.Fprintf(h, "OFFLINE_EXIT|%s|%s|%d", agentID, challenge, window)
	sum := h.Sum(nil)
	offset := int(sum[len(sum)-1] & 0x0f)
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%08d", value%100000000), nil
}

type OfflineVerifier struct {
	mu       sync.Mutex
	agentID  string
	key      []byte
	log      *auditlog.Log
	bootID   string
	active   string
	issuedAt time.Time
	used     map[string]bool
	failed   int
}

func NewOfflineVerifier(agentID string, secret []byte, log *auditlog.Log, bootID ...string) (*OfflineVerifier, error) {
	if !idPattern.MatchString(agentID) || len(secret) != 32 || log == nil {
		return nil, errors.New("invalid offline verifier")
	}
	events, err := log.Events()
	if err != nil {
		return nil, err
	}
	v := &OfflineVerifier{agentID: agentID, key: append([]byte(nil), secret...), log: log, used: make(map[string]bool)}
	if len(bootID) > 1 || (len(bootID) == 1 && !idPattern.MatchString(bootID[0])) {
		return nil, errors.New("invalid Guard boot identity")
	}
	if len(bootID) == 1 {
		v.bootID = bootID[0]
	}
	for _, event := range events {
		switch event.EventType {
		case "offline_exit_reported":
			if c, ok := event.Detail["challenge"].(string); ok && challengePattern.MatchString(c) {
				v.used[c] = true
			}
			v.failed = 0
		case "exit_code_wrong":
			if event.Detail["mode"] == "offline_challenge" {
				v.failed++
			}
		case "exit_authorized":
			v.failed = 0
		}
	}
	if v.failed > maximumFailures {
		v.failed = maximumFailures
	}
	return v, nil
}

// Challenge generates an unbiased CSPRNG challenge. A newer challenge
// invalidates the previous one; it does not reset the failure count.
func (v *OfflineVerifier) Challenge() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failed >= maximumFailures {
		return "", ErrLocked
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	for trial := 0; trial < 20; trial++ {
		var c [6]byte
		for i := range c {
			for {
				var raw [1]byte
				if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
					return "", err
				}
				if raw[0] >= 252 {
					continue
				}
				c[i] = alphabet[int(raw[0])%len(alphabet)]
				break
			}
		}
		candidate := string(c[:])
		if v.used[candidate] || candidate == v.active {
			continue
		}
		v.active = candidate
		v.issuedAt = time.Now()
		return candidate, nil
	}
	return "", errors.New("could not allocate unique offline challenge")
}

// VerifyOffline durably logs every failed attempt and successful challenge
// use. A WAL failure denies exit; it never grants an unrecorded authorization.
func (v *OfflineVerifier) VerifyOffline(challenge, code string, now time.Time, guardSessionNonce ...string) (ExitPermit, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(guardSessionNonce) > 1 || (len(guardSessionNonce) == 1 && guardSessionNonce[0] != "" && !noncePattern.MatchString(guardSessionNonce[0])) {
		return ExitPermit{}, errors.New("invalid Guard session nonce")
	}
	if v.failed >= maximumFailures {
		return ExitPermit{}, ErrLocked
	}
	if v.used[challenge] {
		return ExitPermit{}, ErrReplay
	}
	if !challengePattern.MatchString(challenge) || challenge != v.active || v.issuedAt.IsZero() ||
		now.Before(v.issuedAt.Add(-time.Minute)) || now.After(v.issuedAt.Add(challengeLifetime)) {
		return ExitPermit{}, ErrChallenge
	}
	valid := 0
	matchedWindow := int64(-1)
	if codePattern.MatchString(code) {
		w := now.Unix() / windowSeconds
		for _, candidate := range []int64{w - 1, w, w + 1} {
			if candidate < 0 {
				continue
			}
			expected, err := OfflineCode(v.key, v.agentID, challenge, candidate)
			if err != nil {
				return ExitPermit{}, err
			}
			match := subtle.ConstantTimeCompare([]byte(expected), []byte(code))
			valid |= match
			matchedWindow = int64(subtle.ConstantTimeSelect(match, int(candidate), int(matchedWindow)))
		}
	}
	if valid == 0 {
		detail := map[string]any{"source": "guard", "mode": "offline_challenge", "challenge": challenge, "attempts": v.failed + 1}
		if v.bootID != "" {
			detail["bootId"] = v.bootID
		}
		_, err := v.log.Append("exit_code_wrong", detail, now)
		if err != nil {
			return ExitPermit{}, err
		}
		v.failed++
		if v.failed >= maximumFailures {
			return ExitPermit{}, ErrLocked
		}
		return ExitPermit{}, ErrInvalidCode
	}
	p, err := IssuePermit(v.key, v.agentID, "offline-"+challenge, now.Add(time.Minute))
	if err != nil {
		return ExitPermit{}, err
	}
	detail := map[string]any{"source": "guard", "challenge": challenge, "window": matchedWindow, "permitNonce": p.Nonce, "authId": p.AuthID}
	if v.bootID != "" {
		detail["bootId"] = v.bootID
	}
	if len(guardSessionNonce) == 1 && guardSessionNonce[0] != "" {
		detail["guardSessionNonce"] = guardSessionNonce[0]
	}
	if _, err = v.log.Append("offline_exit_reported", detail, now); err != nil {
		return ExitPermit{}, err
	}
	v.used[challenge] = true
	v.active = ""
	v.failed = 0
	return p, nil
}

func (v *OfflineVerifier) Close() { v.mu.Lock(); defer v.mu.Unlock(); clear(v.key) }

func (v *OfflineVerifier) RemainingAttempts() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return maximumFailures - v.failed
}

// ParseCode is for presentation-layer validation only; never log its value.
func ParseCode(code string) error {
	if !codePattern.MatchString(code) {
		return ErrInvalidCode
	}
	return nil
}

// VerifyChallengeFormat is shared by terminal and tray clients.
func VerifyChallengeFormat(challenge string) bool { return challengePattern.MatchString(challenge) }

// Window documents the clock value supplied to the manager's offline-code UI.
func Window(now time.Time) int64 { return now.Unix() / windowSeconds }
