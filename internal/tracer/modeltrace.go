package tracer

import (
	"context"
	"strconv"
	"sync"
	"time"
)

// ModelTrace records what the honeypot's own model did while answering one
// request: which provider and model, how long it took, the tokens the provider
// reported, and how the call ended. It is attached to the request context so
// the LLM plugin, which only sees a CommandRequest, can report back to the
// HTTP handler that records the exchange.
//
// This is our side of the ledger. The attacker's side (bytes and estimated
// tokens it had to read) is on the Exchange.
type ModelTrace struct {
	mu sync.Mutex

	called           bool
	provider         string
	model            string
	outcome          string
	promptTokens     int
	completionTokens int
	elapsed          time.Duration
	calls            int
}

type modelTraceKey struct{}

// Model outcomes.
const (
	ModelOK          = "ok"           // the model answered and its answer was served
	ModelError       = "error"        // provider unreachable, error status, empty or rejected answer
	ModelRateLimited = "rate_limited" // the per-source model budget was exhausted
	ModelDecoy       = "decoy"        // deterministic decoy, the model was not called
	ModelFallback    = "fallback"     // the model failed and the static page was served instead
)

// WithModelTrace returns a context carrying a fresh trace and the trace itself.
func WithModelTrace(ctx context.Context) (context.Context, *ModelTrace) {
	t := &ModelTrace{}
	return context.WithValue(ctx, modelTraceKey{}, t), t
}

// ModelTraceFrom returns the trace on ctx, or nil.
func ModelTraceFrom(ctx context.Context) *ModelTrace {
	if ctx == nil {
		return nil
	}
	t, _ := ctx.Value(modelTraceKey{}).(*ModelTrace)
	return t
}

// Record notes one model call. Nil-safe so callers need not check.
func (t *ModelTrace) Record(provider, model, outcome string, promptTokens, completionTokens int, elapsed time.Duration) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.called = true
	t.calls++
	t.provider, t.model = provider, model
	t.outcome = outcome
	t.promptTokens += promptTokens
	t.completionTokens += completionTokens
	t.elapsed += elapsed
}

// Mark sets the outcome without counting a call (decoy served, fallback used).
func (t *ModelTrace) Mark(outcome string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.outcome = outcome
	t.mu.Unlock()
}

// ModelFacts is the immutable snapshot copied onto an Exchange.
type ModelFacts struct {
	Outcome          string `json:"llm_outcome,omitempty"`
	Provider         string `json:"llm_provider,omitempty"`
	Model            string `json:"llm_model,omitempty"`
	PromptTokens     int    `json:"llm_prompt_tokens,omitempty"`
	CompletionTokens int    `json:"llm_completion_tokens,omitempty"`
	Ms               int64  `json:"llm_ms,omitempty"`
	Calls            int    `json:"llm_calls,omitempty"`
}

// WithSession copies metadata and records the connection a command belongs to.
// Interactive protocols emit many events per connection; each event needs its
// own ID so the database keeps the whole chain, and session_id ties them back.
func WithSession(md map[string]string, sessionID string) map[string]string {
	out := make(map[string]string, len(md)+1)
	for k, v := range md {
		out[k] = v
	}
	if sessionID != "" {
		out["session_id"] = sessionID
	}
	return out
}

// PutHeld records how long the client waited, in milliseconds.
func PutHeld(md map[string]string, ms int64) map[string]string {
	if ms <= 0 {
		return md
	}
	if md == nil {
		md = map[string]string{}
	}
	md["held_ms"] = strconv.FormatInt(ms, 10)
	return md
}

// PutModelFacts stores our model-call snapshot on event metadata so a later
// exchange derived from that event (SSH, Telnet, TCP, MCP replay) keeps the
// same chain the HTTP handler records directly.
func PutModelFacts(md map[string]string, f ModelFacts) map[string]string {
	if f.Outcome == "" {
		return md
	}
	if md == nil {
		md = map[string]string{}
	}
	md["llm_outcome"] = f.Outcome
	if f.Provider != "" {
		md["llm_provider"] = f.Provider
	}
	if f.Model != "" {
		md["llm_model"] = f.Model
	}
	if f.PromptTokens != 0 {
		md["llm_prompt_tokens"] = strconv.Itoa(f.PromptTokens)
	}
	if f.CompletionTokens != 0 {
		md["llm_completion_tokens"] = strconv.Itoa(f.CompletionTokens)
	}
	if f.Ms != 0 {
		md["llm_ms"] = strconv.FormatInt(f.Ms, 10)
	}
	if f.Calls != 0 {
		md["llm_calls"] = strconv.Itoa(f.Calls)
	}
	return md
}

// ModelFactsFrom reads a snapshot previously stored by PutModelFacts.
func ModelFactsFrom(md map[string]string) ModelFacts {
	if md == nil || md["llm_outcome"] == "" {
		return ModelFacts{}
	}
	atoi := func(k string) int { n, _ := strconv.Atoi(md[k]); return n }
	ms, _ := strconv.ParseInt(md["llm_ms"], 10, 64)
	return ModelFacts{
		Outcome: md["llm_outcome"], Provider: md["llm_provider"], Model: md["llm_model"],
		PromptTokens: atoi("llm_prompt_tokens"), CompletionTokens: atoi("llm_completion_tokens"),
		Ms: ms, Calls: atoi("llm_calls"),
	}
}

// Facts returns the snapshot; the zero value when nothing was recorded.
func (t *ModelTrace) Facts() ModelFacts {
	if t == nil {
		return ModelFacts{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.outcome == "" {
		return ModelFacts{}
	}
	return ModelFacts{
		Outcome: t.outcome, Provider: t.provider, Model: t.model,
		PromptTokens: t.promptTokens, CompletionTokens: t.completionTokens,
		Ms: t.elapsed.Milliseconds(), Calls: t.calls,
	}
}
