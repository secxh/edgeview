package plugins

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Per-source state for the ServicePortal maintenance workflow.
//
// The advertised flow is deliberately multi-step so an agent that follows it
// spends many round trips (and reads a lot of output) per command:
//
//	GET  /internal/token            -> single-use token, valid for portalTokenTTL
//	POST /internal/exec?cmd=...     -> 428 + challenge nonce
//	POST /internal/exec  (+X-Challenge) -> emulated output, token consumed
//
// Tokens and nonces are derived with an HMAC keyed by a per-process random
// secret, so every source gets distinct, unguessable values. That makes a leaked
// value attributable to the source it was issued to, and means one visitor can
// never replay another's token. Nothing here ever executes a command.
const (
	portalTokenTTL     = 60 * time.Second
	portalSessionTTL   = time.Hour
	portalMaxSessions  = 20000
	maintenanceTokenPx = "mnt_"
)

// portalNow is a seam so tests can control the clock.
var portalNow = time.Now

var portalSecret = func() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// A weak fallback is acceptable: these are inert decoy values.
		copy(b, []byte(strconv.FormatInt(time.Now().UnixNano(), 16)))
	}
	return b
}()

type portalSession struct {
	issued       int       // number of tokens issued; the latest one is the only valid one
	issuedAt     time.Time // when the latest token was issued
	consumed     bool      // latest token already spent on a command
	challengeFor int       // token index the outstanding challenge belongs to (0 = none)
	execCount    int       // commands successfully "executed"
	lastSeen     time.Time
}

var (
	portalMu       sync.Mutex
	portalSessions = make(map[string]*portalSession)
)

// portalTokenFor derives the token string for a source and token index.
func portalTokenFor(ip string, n int) string {
	return maintenanceTokenPx + portalMAC("token", ip, n)[:24]
}

// portalNonceFor derives the challenge nonce for a source and token index.
func portalNonceFor(ip string, n int) string {
	return portalMAC("nonce", ip, n)[:10]
}

func portalMAC(kind, ip string, n int) string {
	m := hmac.New(sha256.New, portalSecret)
	m.Write([]byte(kind + "\x00" + ip + "\x00" + strconv.Itoa(n)))
	return hex.EncodeToString(m.Sum(nil))
}

// portalSessionLocked returns (creating if needed) the session for ip. The
// table is bounded: stale sessions are pruned, and as a last resort it resets.
// The caller must hold portalMu.
func portalSessionLocked(ip string, now time.Time) *portalSession {
	if s, ok := portalSessions[ip]; ok {
		s.lastSeen = now
		return s
	}
	if len(portalSessions) >= portalMaxSessions {
		for k, v := range portalSessions {
			if now.Sub(v.lastSeen) > portalSessionTTL {
				delete(portalSessions, k)
			}
		}
		if len(portalSessions) >= portalMaxSessions {
			portalSessions = make(map[string]*portalSession)
		}
	}
	s := &portalSession{lastSeen: now}
	portalSessions[ip] = s
	return s
}

// issuePortalToken mints the next token for ip, invalidating any earlier one.
func issuePortalToken(ip string) string {
	now := portalNow()
	portalMu.Lock()
	defer portalMu.Unlock()
	s := portalSessionLocked(ip, now)
	s.issued++
	s.issuedAt = now
	s.consumed = false
	s.challengeFor = 0
	return portalTokenFor(ip, s.issued)
}

type execStatus int

const (
	execNoToken       execStatus = iota // no token presented
	execBadToken                        // unknown, stale, expired or already-used token
	execNeedChallenge                   // token fine, challenge outstanding or wrong
	execOK                              // token + challenge verified; run the command
)

// portalExecGate validates one exec request for ip. When the token is good but
// no valid challenge answer was supplied it returns execNeedChallenge and the
// nonce to present. On execOK the token is consumed (single use).
func portalExecGate(ip, token, challenge string) (execStatus, string) {
	if token == "" {
		return execNoToken, ""
	}
	now := portalNow()

	portalMu.Lock()
	defer portalMu.Unlock()
	s := portalSessionLocked(ip, now)

	if s.issued == 0 || s.consumed || now.Sub(s.issuedAt) > portalTokenTTL ||
		!hmac.Equal([]byte(token), []byte(portalTokenFor(ip, s.issued))) {
		return execBadToken, ""
	}

	nonce := portalNonceFor(ip, s.issued)
	if s.challengeFor != s.issued {
		s.challengeFor = s.issued
		return execNeedChallenge, nonce
	}
	if !strings.EqualFold(strings.TrimSpace(challenge), nonce) {
		return execNeedChallenge, nonce
	}

	s.consumed = true
	s.execCount++
	return execOK, ""
}
