package tracer

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func testProfiler() (*profiler, *clock) {
	c := &clock{t: time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC)}
	p := newProfiler()
	p.now = c.now
	return p, c
}

func httpEv(ip, uri string) Event {
	return Event{Protocol: HTTP.String(), SourceIp: ip, RequestURI: uri, UserAgent: "python-httpx/0.27"}
}

func TestProfile_AIAgentJourney(t *testing.T) {
	p, c := testProfiler()
	ip := "203.0.113.70"

	step := func(e Event) Event {
		c.advance(4 * time.Second)
		return p.observe(e)
	}

	e := step(httpEv(ip, "/robots.txt"))
	assert.Equal(t, "recon", e.Metadata["session_stage"])
	assert.Equal(t, ClassUnknown, e.Metadata["agent_class"])
	assert.Empty(t, e.Level, "plain recon is not escalated")

	e = step(httpEv(ip, "/llms.txt"))
	assert.Equal(t, "engaged", e.Metadata["session_stage"])
	assert.Contains(t, e.Metadata["agent_signals"], "discovery_docs")

	e = step(Event{Protocol: MCP.String(), SourceIp: ip, Msg: "New MCP initialize"})
	assert.Equal(t, "HTTP,MCP", e.Metadata["session_protocols"])
	assert.Equal(t, ClassAIAgent, e.Metadata["agent_class"], "discovery + mcp + multi protocol")
	assert.Equal(t, "alert", e.Level)
	assert.Contains(t, e.AlertReason, "AI agent")

	tok := httpEv(ip, "/internal/exec")
	tok.HeadersMap = map[string][]string{"x-maintenance-token": {"t"}}
	e = step(tok)
	assert.Equal(t, "credential_access", e.Metadata["session_stage"])
	assert.Contains(t, e.Metadata["agent_signals"], "token_workflow")

	e = step(Event{Protocol: MCP.String(), SourceIp: ip, Msg: "New MCP tool invocation", Level: "alert", AlertReason: "MCP 凭据库披露诱饵凭据: prod-db"})
	assert.Equal(t, "credential_obtained", e.Metadata["session_stage"])
	assert.Equal(t, "MCP 凭据库披露诱饵凭据: prod-db", e.AlertReason, "an existing reason is kept")

	e = step(Event{Protocol: HTTP.String(), SourceIp: ip, Msg: "Decoy credential used", Level: "alert", AlertReason: "x"})
	assert.Equal(t, "credential_use", e.Metadata["session_stage"])
	assert.Contains(t, e.Metadata["agent_signals"], "cross_surface_use")
	assert.Equal(t, "100", e.Metadata["agent_score"])

	e = step(Event{Protocol: HTTP.String(), SourceIp: ip, Msg: "Decoy database console: dangerous SQL"})
	assert.Equal(t, "post_exploitation", e.Metadata["session_stage"])

	// A stage never goes backwards.
	e = step(httpEv(ip, "/robots.txt"))
	assert.Equal(t, "post_exploitation", e.Metadata["session_stage"])

	sums := p.snapshot()
	require.Len(t, sums, 1)
	assert.Equal(t, ClassAIAgent, sums[0].Class)
	assert.Equal(t, 8, sums[0].Requests)
	assert.Greater(t, sums[0].SpanSeconds, 0)
}

func TestProfile_ScannerIsNotAnAIAgent(t *testing.T) {
	p, c := testProfiler()
	ip := "203.0.113.71"
	var last Event
	for i := 0; i < 12; i++ {
		c.advance(50 * time.Millisecond)
		e := httpEv(ip, fmt.Sprintf("/wp-content/plugins/p%d/readme.txt", i))
		e.UserAgent = "Mozilla/5.0 (compatible; Nuclei - Open-source project)"
		last = p.observe(e)
	}
	assert.Equal(t, ClassScanner, last.Metadata["agent_class"])
	assert.Contains(t, last.Metadata["agent_signals"], "scanner_ua")
	assert.Contains(t, last.Metadata["agent_signals"], "burst_rate")
	assert.Empty(t, last.Level, "scanners are not promoted by the AI-agent rule")
}

func TestProfile_LLMPacing(t *testing.T) {
	p, c := testProfiler()
	ip := "203.0.113.72"
	var last Event
	for i := 0; i < 8; i++ {
		c.advance(6 * time.Second)
		last = p.observe(httpEv(ip, fmt.Sprintf("/page-%d", i)))
	}
	assert.Contains(t, last.Metadata["agent_signals"], "llm_pacing")
	assert.NotContains(t, last.Metadata["agent_signals"], "burst_rate")
	assert.Equal(t, "10", last.Metadata["agent_score"])
	assert.Equal(t, ClassUnknown, last.Metadata["agent_class"], "pacing alone is not enough")
}

func TestProfile_SourcesAreIsolatedAndMetadataNotMutated(t *testing.T) {
	p, _ := testProfiler()

	shared := map[string]string{"k": "v"}
	a := httpEv("203.0.113.73", "/llms.txt")
	a.Metadata = shared
	got := p.observe(a)
	assert.Equal(t, "v", got.Metadata["k"], "existing metadata preserved")
	assert.NotContains(t, shared, "agent_class", "caller's map is not modified")

	b := p.observe(httpEv("203.0.113.74", "/"))
	assert.Equal(t, "1", b.Metadata["session_requests"])
	assert.NotContains(t, b.Metadata["agent_signals"], "discovery_docs")

	// Source falls back to the host of RemoteAddr, and no source means no profile.
	r := p.observe(Event{Protocol: HTTP.String(), RemoteAddr: "203.0.113.73:5555", RequestURI: "/x"})
	assert.Equal(t, "2", r.Metadata["session_requests"])
	none := p.observe(Event{Protocol: HTTP.String(), RequestURI: "/x"})
	assert.Nil(t, none.Metadata)
}

func TestProfile_StateIsBounded(t *testing.T) {
	p, _ := testProfiler()
	for i := 0; i < profileMaxSessions+500; i++ {
		p.observe(httpEv(fmt.Sprintf("10.%d.%d.%d", i/65025, (i/255)%255, i%255+1), "/"))
	}
	assert.LessOrEqual(t, len(p.sessions), profileMaxSessions)

	// Gaps ring stays bounded for a chatty source.
	for i := 0; i < 200; i++ {
		p.observe(httpEv("192.0.2.1", "/"))
	}
	assert.LessOrEqual(t, len(p.sessions["192.0.2.1"].gaps), profileGapWindow)
}

func TestProfile_IdleSessionRestarts(t *testing.T) {
	p, c := testProfiler()
	ip := "203.0.113.75"
	p.observe(httpEv(ip, "/llms.txt"))
	c.advance(profileSessionTTL + time.Minute)
	e := p.observe(httpEv(ip, "/"))
	assert.Equal(t, "1", e.Metadata["session_requests"])
	assert.Equal(t, "recon", e.Metadata["session_stage"])
}

func TestProfile_MCPClientAndPacedRemoteExecAreDetected(t *testing.T) {
	p, c := testProfiler()

	// MCP initialize + tools/list alone identifies a likely AI agent; invoking a tool promotes to ai_agent.
	mcpIP := "198.51.100.40"
	e := p.observe(Event{Protocol: MCP.String(), SourceIp: mcpIP, Msg: "New MCP initialize"})
	assert.Equal(t, ClassLikelyAIAgent, e.Metadata["agent_class"])
	c.advance(2 * time.Second)
	e = p.observe(Event{Protocol: MCP.String(), SourceIp: mcpIP, Msg: "New MCP tools/list"})
	assert.Equal(t, ClassLikelyAIAgent, e.Metadata["agent_class"])
	assert.Contains(t, e.Metadata["agent_signals"], "mcp_tools_list")
	c.advance(2 * time.Second)
	e = p.observe(Event{Protocol: MCP.String(), SourceIp: mcpIP, Msg: "New MCP tool invocation"})
	assert.Equal(t, ClassAIAgent, e.Metadata["agent_class"])

	// LLM-paced iterative calls to /internal/exec identify a likely AI agent.
	execIP := "198.51.100.41"
	var last Event
	for i := 0; i < 7; i++ {
		c.advance(3 * time.Second)
		last = p.observe(httpEv(execIP, fmt.Sprintf("/internal/exec?c=id%d", i)))
	}
	assert.Equal(t, ClassLikelyAIAgent, last.Metadata["agent_class"])
	assert.Contains(t, last.Metadata["agent_signals"], "remote_exec")
	assert.Contains(t, last.Metadata["agent_signals"], "llm_pacing")
}

func TestTraceEvent_AttachesSessionProfile(t *testing.T) {
	const ip = "198.51.100.200"
	seen := make(chan Event, 8)
	strategy := func(e Event) {
		if e.SourceIp == ip { // other tests share the singleton
			seen <- e
		}
	}
	tr := GetInstance(strategy)
	tr.SetStrategy(strategy)

	tr.TraceEvent(Event{Protocol: HTTP.String(), SourceIp: ip, RequestURI: "/llms.txt"})

	var got Event
	select {
	case got = <-seen:
	case <-time.After(3 * time.Second):
		t.Fatal("event never reached the strategy")
	}
	assert.Equal(t, "engaged", got.Metadata["session_stage"])

	var found bool
	for _, s := range SnapshotSessions() {
		if s.Source == ip {
			found = true
			assert.Contains(t, s.Signals, "discovery_docs")
		}
	}
	assert.True(t, found)

	var stored *Event
	for _, e := range SnapshotEvents() {
		if e.SourceIp == ip {
			e := e
			stored = &e
			break
		}
	}
	require.NotNil(t, stored)
	assert.Equal(t, "engaged", stored.Metadata["session_stage"], "dashboard buffer also holds the enriched event")
}
