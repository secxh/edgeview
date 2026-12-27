// Package stall holds the response hold-back helpers shared by the line-oriented
// protocol strategies (SSH, Telnet): wait responseDelayMs plus random jitter
// before replying, to slow automated clients down. The HTTP strategy has its own
// richer variant (concurrency gate, drip-feeding).
package stall

import (
	"context"
	"math/rand"
	"time"
)

// Max caps a single hold-back so a misconfigured value cannot pin a session
// goroutine for long.
const Max = 60 * time.Second

// Duration returns responseDelayMs plus a random 0..jitterMs, clamped to
// [0, Max].
func Duration(responseDelayMs, jitterMs int) time.Duration {
	ms := responseDelayMs
	if ms < 0 {
		ms = 0
	}
	if jitterMs > 0 {
		ms += rand.Intn(jitterMs + 1)
	}
	d := time.Duration(ms) * time.Millisecond
	if d > Max {
		d = Max
	}
	return d
}

// Sleep waits for d or until ctx is done (the client went away). It reports
// whether the full duration elapsed.
func Sleep(ctx context.Context, d time.Duration) bool {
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
