package tracer

import (
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
)

// An Exchange is what the honeypot did in answer to one request: how much it
// sent back and how long it kept the client waiting. Requests are traced the
// moment they arrive (so a hit is recorded even if the client gives up while
// being stalled), which is before the answer exists; the exchange is recorded
// afterwards and linked to the request event by EventID.
//
// Together the two describe what an AI agent "spent" on us: its own request
// bytes, the response bytes its model has to read, and the wall-clock time it
// was held.
type Exchange struct {
	EventID  string `json:"event_id"`
	Time     string `json:"time"`
	Protocol string `json:"protocol"`
	Source   string `json:"source"`
	// Surface is the service that answered (its description).
	Surface string `json:"surface,omitempty"`
	// Lure names the route / tool that answered.
	Lure       string `json:"lure,omitempty"`
	ReqBytes   int    `json:"req_bytes"`
	RespBytes  int    `json:"resp_bytes"`
	RespStatus int    `json:"resp_status,omitempty"`
	// HeldMs is how long the client waited for the answer (request received to
	// response fully written), including deliberate delay and slow drip.
	HeldMs int64 `json:"held_ms"`
	// RespPreview is the beginning of the body that was served, so an analyst
	// can see exactly what the attacker's model was made to read. Bounded by
	// MaxPreviewBytes; RespTruncated says whether anything was cut.
	RespPreview   string `json:"resp_preview,omitempty"`
	RespTruncated bool   `json:"resp_truncated,omitempty"`
	// Model is what our own model did for this request (empty when no
	// model-backed route was involved).
	Model ModelFacts `json:"model,omitempty"`
}

// MaxPreviewBytes bounds the stored response preview.
const MaxPreviewBytes = 4096

// Preview cuts a response body down to MaxPreviewBytes on a rune boundary.
func Preview(body string) (string, bool) {
	if len(body) <= MaxPreviewBytes {
		return body, false
	}
	cut := MaxPreviewBytes
	for cut > 0 && !utf8.RuneStart(body[cut]) {
		cut--
	}
	return body[:cut], true
}

// bytesPerToken is the rule-of-thumb used to turn bytes into LLM tokens. It is
// an estimate, not a measurement: the real count depends on the attacker's
// tokenizer, which is unknown.
const bytesPerToken = 4

// EstimateTokens converts a byte count into an estimated LLM token count.
func EstimateTokens(bytes int) int {
	if bytes <= 0 {
		return 0
	}
	return (bytes + bytesPerToken - 1) / bytesPerToken
}

type sinks struct {
	mu        sync.RWMutex
	events    []func(Event)
	exchanges []func(Exchange)
}

var globalSinks sinks

// AddEventSink registers a consumer called for every traced event after it has
// been enriched with session facts. The function must not block: it runs on the
// request path (queue and return).
func AddEventSink(fn func(Event)) {
	globalSinks.mu.Lock()
	globalSinks.events = append(globalSinks.events, fn)
	globalSinks.mu.Unlock()
}

// AddExchangeSink registers a consumer called for every recorded exchange. Same
// no-blocking rule as AddEventSink.
func AddExchangeSink(fn func(Exchange)) {
	globalSinks.mu.Lock()
	globalSinks.exchanges = append(globalSinks.exchanges, fn)
	globalSinks.mu.Unlock()
}

// ResetSinks removes every registered sink (tests, shutdown).
func ResetSinks() {
	globalSinks.mu.Lock()
	globalSinks.events, globalSinks.exchanges = nil, nil
	globalSinks.mu.Unlock()
}

func emitEvent(e Event) {
	globalSinks.mu.RLock()
	fns := globalSinks.events
	globalSinks.mu.RUnlock()
	for _, fn := range fns {
		fn(e)
	}
}

func emitExchange(x Exchange) {
	globalSinks.mu.RLock()
	fns := globalSinks.exchanges
	globalSinks.mu.RUnlock()
	for _, fn := range fns {
		fn(x)
	}
}

// RecordExchange records the answer to a previously traced request. It folds
// the exchange into the source's session totals, writes it to the log (so a
// restart can rebuild the totals) and hands it to the registered sinks. A no-op
// before the tracer exists.
func RecordExchange(x Exchange) {
	if singleton == nil || x.EventID == "" {
		return
	}
	if x.Time == "" {
		x.Time = time.Now().UTC().Format(time.RFC3339)
	}
	if singleton.profiles != nil {
		singleton.profiles.observeExchange(x)
	}
	log.WithFields(log.Fields{"exchange": x}).Info("New Exchange")
	emitExchange(x)
}

// restoreExchange folds a historical exchange into session totals only: it is
// neither logged again nor sent to sinks.
func restoreExchange(x Exchange) {
	if singleton != nil && singleton.profiles != nil {
		singleton.profiles.observeExchange(x)
	}
}

// RestoreExchange replays a logged exchange at startup.
func RestoreExchange(x Exchange) { restoreExchange(x) }

// exchangeFromEvent derives the exchange of a non-HTTP event that already
// carries the output it produced (MCP tool calls, SSH/Telnet commands).
func exchangeFromEvent(e Event) (Exchange, bool) {
	if e.Protocol == HTTP.String() || e.CommandOutput == "" || e.ID == "" {
		return Exchange{}, false
	}
	var held int64
	if v, ok := e.Metadata["held_ms"]; ok {
		held, _ = strconv.ParseInt(v, 10, 64)
	}
	preview, truncated := Preview(e.CommandOutput)
	return Exchange{
		EventID:       e.ID,
		Time:          e.DateTime,
		Protocol:      e.Protocol,
		Source:        sourceOf(e),
		Surface:       e.Description,
		Lure:          e.Handler,
		ReqBytes:      len(e.Command) + len(e.Body),
		RespBytes:     len(e.CommandOutput),
		HeldMs:        held,
		RespPreview:   preview,
		RespTruncated: truncated,
		Model:         ModelFactsFrom(e.Metadata),
	}, true
}

// ExchangeFromEvent exposes exchangeFromEvent for importers that replay logged
// events (non-HTTP exchanges are not logged separately).
func ExchangeFromEvent(e Event) (Exchange, bool) { return exchangeFromEvent(e) }
