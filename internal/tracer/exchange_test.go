package tracer

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExchangeFromEvent(t *testing.T) {
	_, ok := exchangeFromEvent(Event{Protocol: HTTP.String(), ID: "x", CommandOutput: "out"})
	assert.False(t, ok, "HTTP exchanges are recorded by the handler")
	_, ok = exchangeFromEvent(Event{Protocol: "MCP", ID: "x"})
	assert.False(t, ok, "no output, no exchange")

	x, ok := exchangeFromEvent(Event{
		Protocol: "MCP", ID: "e1", SourceIp: "203.0.113.9", Command: "tool", Body: "{}", CommandOutput: "twelve bytes",
		Description: "mcp", Handler: "vault", Metadata: map[string]string{"held_ms": "1500"},
	})
	require.True(t, ok)
	assert.Equal(t, 12, x.RespBytes)
	assert.Equal(t, 6, x.ReqBytes)
	assert.Equal(t, int64(1500), x.HeldMs)
	assert.Equal(t, "203.0.113.9", x.Source)
	assert.Equal(t, "twelve bytes", x.RespPreview)

	x, ok = exchangeFromEvent(Event{
		Protocol: "SSH", ID: "e2", SourceIp: "203.0.113.9", Command: "ls", CommandOutput: "bin",
		Metadata: map[string]string{
			"held_ms": "40", "session_id": "sess",
			"llm_outcome": "ok", "llm_provider": "ollama", "llm_model": "llama3.2:1b",
			"llm_prompt_tokens": "11", "llm_completion_tokens": "4", "llm_ms": "30", "llm_calls": "1",
		},
	})
	require.True(t, ok)
	assert.Equal(t, "ok", x.Model.Outcome)
	assert.Equal(t, "ollama", x.Model.Provider)
	assert.Equal(t, 11, x.Model.PromptTokens)
	assert.Equal(t, int64(40), x.HeldMs)
}

func TestEstimateTokens(t *testing.T) {
	assert.Equal(t, 0, EstimateTokens(0))
	assert.Equal(t, 0, EstimateTokens(-5))
	assert.Equal(t, 250, EstimateTokens(1000))
}

func TestSinksReceiveEventsAndExchanges(t *testing.T) {
	GetInstance(func(Event) {})
	ResetSinks()
	defer ResetSinks()

	var mu sync.Mutex
	var events []Event
	var exchanges []Exchange
	AddEventSink(func(e Event) { mu.Lock(); events = append(events, e); mu.Unlock() })
	AddExchangeSink(func(x Exchange) { mu.Lock(); exchanges = append(exchanges, x); mu.Unlock() })

	singleton.TraceEvent(Event{Protocol: "MCP", ID: "sink-1", SourceIp: "203.0.113.31", CommandOutput: "abcd",
		Command: "x", Metadata: map[string]string{"held_ms": "200"}})
	RecordExchange(Exchange{EventID: "sink-2", Source: "203.0.113.31", ReqBytes: 4, RespBytes: 400, HeldMs: 800})
	RecordExchange(Exchange{}) // no event id: ignored

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, events, 1)
	assert.Equal(t, "sink-1", events[0].ID)
	require.Len(t, exchanges, 2)

	var found SessionSummary
	for _, s := range SnapshotSessions() {
		if s.Source == "203.0.113.31" {
			found = s
		}
	}
	assert.Equal(t, 2, found.Exchanges)
	assert.Equal(t, int64(1), found.HeldSeconds)
	assert.Equal(t, 101, found.EstTokensRead)
}
