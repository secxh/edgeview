package insight

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mev(id, ip string, at time.Time, stage, class string, score int) tracer.Event {
	return tracer.Event{
		ID: id, DateTime: at.UTC().Format(time.RFC3339), Protocol: "HTTP", SourceIp: ip,
		Description: "WordPress", HTTPMethod: "GET", RequestURI: "/wp-login.php?x=1", UserAgent: "artex/1.0",
		Level: "alert", AlertReason: "敏感路径: /wp-login.php", Handler: "wp-login",
		Metadata: map[string]string{"session_stage": stage, "agent_class": class,
			"agent_score": fmt.Sprint(score), "agent_signals": "fast,machine-like"},
	}
}

func TestEmptyOverviewJSONUsesArrays(t *testing.T) {
	m := NewMemory(10)
	o, err := m.Overview(context.Background(), ParseRange("24h", time.Now()))
	require.NoError(t, err)
	raw, err := json.Marshal(o)
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	for _, key := range []string{"trend", "countries", "features", "owasp", "held"} {
		if _, ok := decoded[key].([]any); !ok {
			t.Fatalf("%s encoded as %T, want array", key, decoded[key])
		}
	}
}

func TestMemoryRepository(t *testing.T) {
	m := NewMemory(100)
	ctx := context.Background()
	now := time.Now().UTC()
	m.AddEvent(mev("e1", "203.0.113.7", now.Add(-3*time.Minute), "recon", "unknown", 10))
	m.AddEvent(mev("e2", "203.0.113.7", now.Add(-2*time.Minute), "credential_access", "likely_ai_agent", 55))
	m.AddEvent(mev("e3", "203.0.113.7", now.Add(-1*time.Minute), "credential_use", "ai_agent", 90))
	m.AddEvent(mev("e4", "2001:db8::1", now.Add(-30*time.Second), "recon", "scanner", 5))
	noise := mev("n1", "198.51.100.9", now, "", "", 0)
	noise.Level, noise.AlertReason = "", ""
	m.AddEvent(noise)
	m.AddExchange(tracer.Exchange{EventID: "e1", Source: "203.0.113.7", Surface: "WordPress", Lure: "wp-login", ReqBytes: 100, RespBytes: 4000, RespStatus: 200, HeldMs: 2500})
	m.AddExchange(tracer.Exchange{EventID: "e3", Source: "203.0.113.7", Surface: "WordPress", Lure: "wp-login", ReqBytes: 50, RespBytes: 8000, RespStatus: 200, HeldMs: 7500})

	r := ParseRange("24h", time.Now())
	o, err := m.Overview(ctx, r)
	require.NoError(t, err)
	assert.Equal(t, 5, o.Events)
	assert.Equal(t, 4, o.Alerts)
	assert.Equal(t, 2, o.Sources)
	assert.Equal(t, 1, o.ByClass["ai_agent"])
	assert.Equal(t, int64(10), o.Cost.HeldSeconds)
	assert.Equal(t, int64(10000), o.Cost.HeldMs)
	require.NotEmpty(t, o.Held)
	assert.Equal(t, "203.0.113.7", o.Held[0].IP)
	assert.Equal(t, int64(10), o.Held[0].HeldSeconds)
	assert.Equal(t, int64(10000), o.Held[0].HeldMs)
	assert.Equal(t, int64(3000), o.Cost.EstTokensRead)
	require.NotEmpty(t, o.Features)
	assert.Equal(t, "敏感路径", o.Features[0].Name)
	total := 0
	for _, b := range o.Trend {
		total += b.Events
	}
	assert.Equal(t, 5, total)

	pg, err := m.Sources(ctx, SourceFilter{Range: r, Sort: "score"})
	require.NoError(t, err)
	require.Equal(t, 2, pg.Total)
	assert.Equal(t, "203.0.113.7", pg.Rows[0].IP)
	assert.Equal(t, "credential_use", pg.Rows[0].Stage)
	assert.Equal(t, 90, pg.Rows[0].AgentScore)
	sum := 0
	for _, n := range pg.Rows[0].Spark {
		sum += n
	}
	assert.Equal(t, 3, sum)
	f, _ := m.Sources(ctx, SourceFilter{Range: r, Class: "scanner"})
	assert.Equal(t, 1, f.Total)
	f, _ = m.Sources(ctx, SourceFilter{Range: r, Q: "artex"})
	assert.Equal(t, 2, f.Total)

	d, ok, err := m.SourceDetail(ctx, "203.0.113.7", r, 1, 300)
	require.NoError(t, err)
	require.True(t, ok)
	require.Len(t, d.Steps, 3)
	assert.Equal(t, 3, d.StepsTotal)
	assert.Equal(t, int64(10), d.Steps[2].CumHeldSeconds)
	assert.Equal(t, int64(10000), d.Steps[2].CumHeldMs)
	assert.Equal(t, int64(3000), d.Steps[2].CumTokens)
	require.Len(t, d.Chain, 3)
	assert.Equal(t, "recon", d.Chain[0].Stage)
	d2, _, _ := m.SourceDetail(ctx, "203.0.113.7", r, 1, 2)
	assert.True(t, d2.Truncated)
	assert.Len(t, d2.Steps, 2)
	assert.Equal(t, d.Steps[0].EventID, d2.Steps[0].EventID)
	d3, _, _ := m.SourceDetail(ctx, "203.0.113.7", r, 2, 2)
	assert.Len(t, d3.Steps, 1)
	assert.Equal(t, d.Steps[2].EventID, d3.Steps[0].EventID)
	_, ok, _ = m.SourceDetail(ctx, "9.9.9.9", r, 1, 10)
	assert.False(t, ok)

	ep, _ := m.Events(ctx, EventFilter{Range: r, Level: "alert"})
	assert.Equal(t, 4, ep.Total)
	ep, _ = m.Events(ctx, EventFilter{Range: r, Level: "noise"})
	assert.Equal(t, 1, ep.Total)
	ep, _ = m.Events(ctx, EventFilter{Range: r, Source: "203.0.113.7", PageSize: 2, Page: 2})
	assert.Equal(t, 3, ep.Total)
	assert.Len(t, ep.Rows, 1)

	ed, ok, _ := m.Event(ctx, "e3")
	require.True(t, ok)
	require.NotNil(t, ed.Exchange)
	assert.Equal(t, 2000, ed.Exchange.EstTokens)
	assert.Contains(t, string(ed.Raw), `"ID":"e3"`)

	sf, _ := m.Surfaces(ctx, r)
	require.Len(t, sf, 1)
	assert.Equal(t, 2, sf[0].Sources)
	assert.Equal(t, int64(10), sf[0].Cost.HeldSeconds)

	ips, _ := m.HitIPs(ctx, r, "")
	assert.Len(t, ips, 2)
	ips, _ = m.HitIPs(ctx, r, "ai_agent")
	assert.Equal(t, []string{"203.0.113.7"}, ips)
}

func TestMemoryIsBounded(t *testing.T) {
	m := NewMemory(10)
	for i := 0; i < 50; i++ {
		id := fmt.Sprint(i)
		m.AddEvent(tracer.Event{ID: id, DateTime: time.Now().UTC().Format(time.RFC3339)})
		m.AddExchange(tracer.Exchange{EventID: id})
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	assert.Len(t, m.events, 10)
	assert.LessOrEqual(t, len(m.exchanges), 10)
}

func TestParseRangeAndBuckets(t *testing.T) {
	now := time.Now()
	for in, want := range map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour,
		"30d": 30 * 24 * time.Hour, "bogus": 24 * time.Hour} {
		r := ParseRange(in, now)
		assert.InDelta(t, want.Seconds()+1, r.To.Sub(r.From).Seconds(), 1.5, in)
		step := BucketFor(r)
		n := len(FillBuckets(r, step, nil))
		assert.True(t, n >= 2 && n <= 62, "%s: %d buckets", in, n)
	}
}

func TestMemoryAgentType(t *testing.T) {
	m := NewMemory(100)
	ctx := context.Background()
	now := time.Now().UTC()
	mk := func(id, ip string, at time.Time, typ string) tracer.Event {
		md := map[string]string{"agent_class": "ai_agent", "agent_score": "80", "session_stage": "recon"}
		if typ != "" {
			md["agent_type"] = typ
		}
		return tracer.Event{ID: id, DateTime: at.Format(time.RFC3339), Protocol: "HTTP", SourceIp: ip,
			RequestURI: "/", Level: "alert", Metadata: md}
	}
	m.AddEvent(mk("a1", "203.0.113.1", now.Add(-2*time.Minute), ""))
	m.AddEvent(mk("a2", "203.0.113.1", now.Add(-time.Minute), "HexStrike"))
	m.AddEvent(mk("b1", "203.0.113.2", now.Add(-time.Minute), ""))
	r := ParseRange("24h", now)

	src, _ := m.Sources(ctx, SourceFilter{Range: r, Q: "hexstrike"})
	if len(src.Rows) != 1 || src.Rows[0].AgentType != "HexStrike" {
		t.Fatalf("sources: %+v", src.Rows)
	}
	evs, _ := m.Events(ctx, EventFilter{Range: r})
	for _, e := range evs.Rows {
		want := ""
		if e.Source == "203.0.113.1" {
			want = "HexStrike"
		}
		if e.AgentType != want {
			t.Fatalf("event %s agent type %q", e.ID, e.AgentType)
		}
	}
	if d, _, _ := m.Event(ctx, "a1"); d.AgentType != "HexStrike" {
		t.Fatalf("event detail agent type %q", d.AgentType)
	}
	o, _ := m.Overview(ctx, r)
	for _, h := range o.Held {
		if h.IP == "203.0.113.1" && h.AgentType != "HexStrike" {
			t.Fatalf("held agent type %q", h.AgentType)
		}
	}
}
