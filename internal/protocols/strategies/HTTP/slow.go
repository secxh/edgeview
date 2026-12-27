package HTTP

import (
	"context"
	"math/rand"
	"net/http"
	"sync"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/siteprofile"
	"github.com/edgeview/edgeview/v3/internal/tracer"
)

// Slow-response (tarpit) support for HTTP commands.
//
// A command may hold its response back (responseDelayMs + jitterMs) and/or
// trickle the body out slowly (dripBytesPerSecond). Both waste a client's wall
// clock and, for AI agents, trigger tool time-outs and retries. They are bounded
// so that being slow can never become a way to exhaust the honeypot itself:
//
//   - every delay is clamped, and a response is always finished before the
//     server's own write timeout;
//   - the number of concurrently slowed responses is capped globally and per
//     source; once a cap is hit the response is simply served at full speed.
const (
	// maxResponseDelay clamps responseDelayMs + jitterMs.
	maxResponseDelay = 60 * time.Second
	// slowResponseBudget is the most wall-clock time any single response may be
	// held (delay + drip). It stays below serverWriteTimeout so a dripped body is
	// never cut off by the server's own write deadline.
	slowResponseBudget = 110 * time.Second
	// dripTick is how often a dripped body emits its next chunk.
	dripTick = 100 * time.Millisecond

	slowGlobalLimit = 256
	slowPerIPLimit  = 8
)

// slowGate bounds concurrently slowed responses, globally and per source IP.
type slowGate struct {
	mu     sync.Mutex
	total  int
	perIP  map[string]int
	global int
	local  int
}

func newSlowGate(global, perIP int) *slowGate {
	return &slowGate{perIP: make(map[string]int), global: global, local: perIP}
}

// acquire reserves a slow-response slot for ip. It reports false when either
// cap is reached, in which case the caller must respond without slowing.
func (g *slowGate) acquire(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total >= g.global || g.perIP[ip] >= g.local {
		return false
	}
	g.total++
	g.perIP[ip]++
	return true
}

func (g *slowGate) release(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total > 0 {
		g.total--
	}
	if n := g.perIP[ip]; n <= 1 {
		delete(g.perIP, ip)
	} else {
		g.perIP[ip] = n - 1
	}
}

var httpSlowGate = newSlowGate(slowGlobalLimit, slowPerIPLimit)

// isSlow reports whether the command asks for any slow-response behaviour.
func isSlow(c parser.Command) bool {
	return c.ResponseDelayMs > 0 || c.JitterMs > 0 || c.DripBytesPerSecond > 0
}

// responseDelay returns the configured hold-back for one response:
// responseDelayMs plus a random 0..jitterMs, clamped to maxResponseDelay.
func responseDelay(c parser.Command) time.Duration {
	ms := c.ResponseDelayMs
	if ms < 0 {
		ms = 0
	}
	if c.JitterMs > 0 {
		ms += rand.Intn(c.JitterMs + 1)
	}
	d := time.Duration(ms) * time.Millisecond
	if d > maxResponseDelay {
		d = maxResponseDelay
	}
	return d
}

// tarpitPlan combines a route's static slow settings with adaptive progressive
// delay based on whether this request triggered an alert and how deeply the
// source IP has engaged the honeypot (scanner, likely AI agent, AI agent, and
// repeat hits). Normal visitors with no alert and no attacker classification
// keep only the route's static settings (0 ms for ordinary pages).
func tarpitPlan(cmd *parser.Command, isAlert bool, class, stage string, requests, bodyLen int, cfg siteprofile.Profile) (time.Duration, int) {
	var baseDelay time.Duration
	var baseDrip int
	if cmd != nil {
		baseDelay = responseDelay(*cmd)
		baseDrip = cmd.DripBytesPerSecond
	}
	mode := cfg.TarpitMode
	if mode == "" {
		mode = siteprofile.DefaultTarpitMode
	}
	if mode == siteprofile.TarpitOff {
		return baseDelay, baseDrip
	}

	rank := tracer.StageRank(stage)
	tier := 0
	switch {
	case class == tracer.ClassAIAgent || rank >= 3:
		tier = 3
	case class == tracer.ClassLikelyAIAgent || rank >= 1:
		tier = 2
	case isAlert || class == tracer.ClassScanner:
		tier = 1
	}
	if tier == 0 {
		return baseDelay, baseDrip
	}

	var addBaseMs, addJitterMs, stepMs, stepCapMs int
	aggressive := mode == siteprofile.TarpitAggressive
	switch tier {
	case 1:
		if aggressive {
			addBaseMs, addJitterMs, stepMs, stepCapMs = 1800, 2000, 250, 5000
		} else {
			addBaseMs, addJitterMs, stepMs, stepCapMs = 800, 1000, 150, 3000
		}
	case 2:
		if aggressive {
			addBaseMs, addJitterMs, stepMs, stepCapMs = 3500, 3500, 300, 6000
		} else {
			addBaseMs, addJitterMs, stepMs, stepCapMs = 1800, 2000, 200, 4000
		}
	default: // tier 3: confirmed AI agent / credential_obtained+
		if aggressive {
			addBaseMs, addJitterMs, stepMs, stepCapMs = 6000, 6000, 400, 8000
		} else {
			addBaseMs, addJitterMs, stepMs, stepCapMs = 3500, 4000, 250, 5000
		}
	}

	extraMs := addBaseMs
	if addJitterMs > 0 {
		extraMs += rand.Intn(addJitterMs + 1)
	}
	if requests > 3 {
		prog := (requests - 3) * stepMs
		if prog > stepCapMs {
			prog = stepCapMs
		}
		extraMs += prog
	}

	total := baseDelay + time.Duration(extraMs)*time.Millisecond
	maxSec := cfg.TarpitMaxSec
	if maxSec <= 0 {
		maxSec = siteprofile.DefaultTarpitMaxSec
	}
	capDelay := time.Duration(maxSec) * time.Second
	if baseDelay > capDelay {
		capDelay = baseDelay
	}
	if capDelay > maxResponseDelay {
		capDelay = maxResponseDelay
	}
	if total > capDelay {
		total = capDelay
	}

	drip := baseDrip
	if drip == 0 && cfg.TarpitDrip && bodyLen >= 1024 {
		var targetSec, minRate int
		switch {
		case tier >= 3 && aggressive:
			targetSec, minRate = 8, 256
		case tier >= 3:
			targetSec, minRate = 5, 512
		case tier == 2 && aggressive:
			targetSec, minRate = 5, 512
		case tier == 2:
			targetSec, minRate = 3, 768
		case tier == 1 && aggressive:
			targetSec, minRate = 2, 1024
		}
		if targetSec > 0 {
			drip = bodyLen / targetSec
			if drip < minRate {
				drip = minRate
			}
		}
	}
	return total, drip
}

// sleepCtx waits for d or until ctx is done (client went away). It reports
// whether the full duration elapsed.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// writeBody writes body to w. With bytesPerSecond > 0 it trickles the body out
// in small flushed chunks until deadline, then sends whatever is left at once,
// so the response always completes in time.
//
// It returns false when the client disconnected mid-body.
func writeBody(ctx context.Context, w http.ResponseWriter, method, body string, bytesPerSecond int, deadline time.Time) bool {
	if bytesPerSecond <= 0 || body == "" || method == http.MethodHead {
		_, err := w.Write([]byte(body))
		return err == nil
	}

	flusher, canFlush := w.(http.Flusher)
	perTick := bytesPerSecond * int(dripTick) / int(time.Second)
	if perTick < 1 {
		perTick = 1
	}

	data := []byte(body)
	ticker := time.NewTicker(dripTick)
	defer ticker.Stop()

	for len(data) > 0 {
		n := perTick
		if time.Now().After(deadline) || n > len(data) {
			n = len(data) // out of time budget: flush the remainder in one go.
		}
		if _, err := w.Write(data[:n]); err != nil {
			return false
		}
		data = data[n:]
		if canFlush {
			flusher.Flush()
		}
		if len(data) == 0 {
			break
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return false
		}
	}
	return true
}
