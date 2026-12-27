package HTTP

import (
	"context"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/siteprofile"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// timedTracer records when each event arrived.
type timedTracer struct {
	mu sync.Mutex
	at []time.Time
}

func (t *timedTracer) TraceEvent(tracer.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.at = append(t.at, time.Now())
}

func slowService(cmd parser.Command) parser.EdgeviewServiceConfiguration {
	cmd.RegexStr = "^/slow$"
	cmd.Handler = "hello world"
	cmd.StatusCode = 200
	sc := parser.EdgeviewServiceConfiguration{Commands: []parser.Command{cmd}}
	if err := sc.CompileCommandRegex(); err != nil {
		panic(err)
	}
	return sc
}

func serve(handlerCmd parser.Command, ctx context.Context, tr tracer.Tracer) (*httptest.ResponseRecorder, time.Duration) {
	h := newHTTPHandler(slowService(handlerCmd), tr)
	req := httptest.NewRequest("GET", "/slow", nil).WithContext(ctx)
	req.RequestURI = "/slow"
	req.RemoteAddr = "203.0.113.7:5555"
	rec := httptest.NewRecorder()
	start := time.Now()
	h.ServeHTTP(rec, req)
	return rec, time.Since(start)
}

func TestSlowGate_CapsGlobalAndPerIP(t *testing.T) {
	g := newSlowGate(3, 2)
	require.True(t, g.acquire("a"))
	require.True(t, g.acquire("a"))
	assert.False(t, g.acquire("a"), "per-IP cap")
	require.True(t, g.acquire("b"))
	assert.False(t, g.acquire("c"), "global cap")

	g.release("a")
	assert.True(t, g.acquire("c"), "slot freed")
	g.release("a")
	g.release("b")
	g.release("c")
	assert.Equal(t, 0, g.total)
	assert.Empty(t, g.perIP, "per-IP table must not leak entries")
}

func TestResponseDelay_ClampAndJitter(t *testing.T) {
	assert.Equal(t, time.Duration(0), responseDelay(parser.Command{}))
	assert.Equal(t, 200*time.Millisecond, responseDelay(parser.Command{ResponseDelayMs: 200}))
	assert.Equal(t, maxResponseDelay, responseDelay(parser.Command{ResponseDelayMs: 10_000_000}))
	for i := 0; i < 200; i++ {
		d := responseDelay(parser.Command{ResponseDelayMs: 100, JitterMs: 50})
		assert.GreaterOrEqual(t, d, 100*time.Millisecond)
		assert.LessOrEqual(t, d, 150*time.Millisecond)
	}
}

func TestHandler_DelayHoldsResponseButTracesImmediately(t *testing.T) {
	tr := &timedTracer{}
	rec, elapsed := serve(parser.Command{ResponseDelayMs: 250}, context.Background(), tr)

	assert.Equal(t, 200, rec.Code)
	assert.Equal(t, "hello world", rec.Body.String())
	assert.GreaterOrEqual(t, elapsed, 240*time.Millisecond)

	require.Len(t, tr.at, 1)
	// The event must be logged at the start of the request, not after the stall.
	started := time.Now().Add(-elapsed)
	assert.Less(t, tr.at[0].Sub(started), 100*time.Millisecond)
}

func TestHandler_NoDelayWhenNotConfigured(t *testing.T) {
	_, elapsed := serve(parser.Command{}, context.Background(), &mockTracer{})
	assert.Less(t, elapsed, 100*time.Millisecond)
}

func TestHeldMillisecondsKeepsShortWaits(t *testing.T) {
	assert.Equal(t, int64(0), heldMilliseconds(0))
	assert.Equal(t, int64(1), heldMilliseconds(200*time.Microsecond))
	assert.Equal(t, int64(1), heldMilliseconds(1400*time.Microsecond))
	assert.Equal(t, int64(2), heldMilliseconds(1600*time.Microsecond))
	assert.Equal(t, int64(503), heldMilliseconds(503*time.Millisecond))
}

func TestTarpitPlan_AdaptiveEscalationAndCaps(t *testing.T) {
	cfg := siteprofile.Defaults()
	cfg.TarpitMaxSec = 10

	// Ordinary visitor gets zero extra delay and no drip.
	d, drip := tarpitPlan(&parser.Command{}, false, "", "recon", 1, 8192, cfg)
	assert.Zero(t, d)
	assert.Zero(t, drip)

	// Alert / scanner gets tier-1 delay.
	d, drip = tarpitPlan(&parser.Command{}, true, tracer.ClassScanner, "recon", 2, 8192, cfg)
	assert.GreaterOrEqual(t, d, 800*time.Millisecond)
	assert.LessOrEqual(t, d, 1800*time.Millisecond)
	assert.Zero(t, drip)

	// Confirmed AI agent gets tier-3 delay + slow body drip and respects max cap.
	d, drip = tarpitPlan(&parser.Command{ResponseDelayMs: 1000}, true, tracer.ClassAIAgent, "post_exploitation", 40, 10240, cfg)
	assert.GreaterOrEqual(t, d, 4500*time.Millisecond)
	assert.LessOrEqual(t, d, 10*time.Second)
	assert.Greater(t, drip, 0)

	// Aggressive mode increases delay further and enables drip for scanners.
	cfg.TarpitMode = siteprofile.TarpitAggressive
	dAgg, dripAgg := tarpitPlan(&parser.Command{}, true, tracer.ClassScanner, "recon", 2, 8192, cfg)
	assert.GreaterOrEqual(t, dAgg, 1800*time.Millisecond)
	assert.Greater(t, dripAgg, 0)

	// Off mode falls back strictly to route delay.
	cfg.TarpitMode = siteprofile.TarpitOff
	dOff, dripOff := tarpitPlan(&parser.Command{ResponseDelayMs: 300}, true, tracer.ClassAIAgent, "post_exploitation", 50, 10240, cfg)
	assert.Equal(t, 300*time.Millisecond, dOff)
	assert.Zero(t, dripOff)
}

func TestHandler_DelayAbortsWhenClientDisconnects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, elapsed := serve(parser.Command{ResponseDelayMs: 30_000}, ctx, &mockTracer{})
	assert.Less(t, elapsed, 2*time.Second)
}

func TestHandler_DelaySkippedWhenSlowBudgetExhausted(t *testing.T) {
	orig := httpSlowGate
	httpSlowGate = newSlowGate(0, 0) // nothing may be slowed
	defer func() { httpSlowGate = orig }()

	rec, elapsed := serve(parser.Command{ResponseDelayMs: 5000}, context.Background(), &mockTracer{})
	assert.Equal(t, 200, rec.Code)
	assert.Equal(t, "hello world", rec.Body.String())
	assert.Less(t, elapsed, time.Second, "must fall back to a full-speed response")
}

func TestHandler_DripDeliversWholeBodySlowly(t *testing.T) {
	// 20 B/s => 2 bytes per 100ms tick: 11 bytes need ~6 ticks (~500ms).
	rec, elapsed := serve(parser.Command{DripBytesPerSecond: 20}, context.Background(), &mockTracer{})

	assert.Equal(t, "hello world", rec.Body.String())
	assert.Equal(t, "11", rec.Header().Get("Content-Length"))
	assert.GreaterOrEqual(t, elapsed, 400*time.Millisecond)
	assert.Less(t, elapsed, 3*time.Second)
}

func TestWriteBody_FlushesRemainderOncePastDeadline(t *testing.T) {
	rec := httptest.NewRecorder()
	start := time.Now()
	// Deadline already passed: the whole body goes out immediately.
	ok := writeBody(context.Background(), rec, "GET", "0123456789", 1, time.Now().Add(-time.Second))
	assert.True(t, ok)
	assert.Equal(t, "0123456789", rec.Body.String())
	assert.Less(t, time.Since(start), 200*time.Millisecond)
}

func TestWriteBody_HeadAndEmptyAreNotDripped(t *testing.T) {
	rec := httptest.NewRecorder()
	start := time.Now()
	assert.True(t, writeBody(context.Background(), rec, "HEAD", "abc", 1, time.Now().Add(time.Hour)))
	assert.True(t, writeBody(context.Background(), rec, "GET", "", 1, time.Now().Add(time.Hour)))
	assert.Less(t, time.Since(start), 200*time.Millisecond)
}
