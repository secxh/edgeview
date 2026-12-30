// Package insight defines the read model behind the dashboard: sources (who is
// attacking), what they did, what it cost them, and the raw trail. It is
// implemented twice: in memory (no database configured) and on PostgreSQL.
package insight

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/edgeview/edgeview/v3/internal/tracer"
)

// ErrNotReady is returned by a repository that cannot answer yet (database
// unreachable or still migrating).
var ErrNotReady = errors.New("database not ready")

// Range is a half-open time window [From, To).
type Range struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// ParseRange turns "24h", "7d", "30d", "90d", or "all" into a window ending now.
func ParseRange(s string, now time.Time) Range {
	d := 24 * time.Hour
	switch s {
	case "1h":
		d = time.Hour
	case "6h":
		d = 6 * time.Hour
	case "7d":
		d = 7 * 24 * time.Hour
	case "30d":
		d = 30 * 24 * time.Hour
	case "90d":
		d = 90 * 24 * time.Hour
	case "all":
		d = 365 * 24 * time.Hour
	}
	return Range{From: now.Add(-d), To: now.Add(time.Second)}
}

// Repository is what the dashboard reads from.
type Repository interface {
	// Kind names the backend ("postgres" or "memory").
	Kind() string
	Overview(ctx context.Context, r Range) (Overview, error)
	Sources(ctx context.Context, f SourceFilter) (SourcePage, error)
	// SourceDetail returns one source with its attack chain and timeline. ok is
	// false when the source is unknown in the window.
	// page <= 0 selects the last page so the console opens on the newest requests.
	SourceDetail(ctx context.Context, ip string, r Range, page, size int) (detail SourceDetail, ok bool, err error)
	Events(ctx context.Context, f EventFilter) (EventPage, error)
	// Event returns one event with its exchange and raw JSON.
	Event(ctx context.Context, id string) (detail EventDetail, ok bool, err error)
	Surfaces(ctx context.Context, r Range) ([]SurfaceRow, error)
	// HitIPs lists every distinct source in the window matching the class
	// filter ("" = all alert sources), most recent first.
	HitIPs(ctx context.Context, r Range, class string) ([]string, error)
}

// Cost is what a source (or the whole honeypot) has spent on the deception.
// Directions are from the attacker's side: BytesSent is what it sent us,
// BytesReceived what we answered. Token figures are estimates derived from
// bytes (see tracer.EstimateTokens): EstTokensRead is what the attacker's model
// had to read (our answers), EstTokensWrote what it generated (its requests).
type Cost struct {
	Exchanges      int   `json:"exchanges"`
	HeldSeconds    int64 `json:"held_seconds"`
	HeldMs         int64 `json:"held_ms"`
	BytesSent      int64 `json:"bytes_sent"`
	BytesReceived  int64 `json:"bytes_received"`
	EstTokensRead  int64 `json:"est_tokens_read"`
	EstTokensWrote int64 `json:"est_tokens_wrote"`
}

type Bucket struct {
	T      time.Time `json:"t"`
	Events int       `json:"events"`
	Alerts int       `json:"alerts"`
}

type CountryCount struct {
	Code  string `json:"code"`
	Name  string `json:"name"`
	Flag  string `json:"flag"`
	Count int    `json:"count"`
}

type NamedCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type Overview struct {
	Range      Range          `json:"range"`
	Events     int            `json:"events"`
	Alerts     int            `json:"alerts"`
	Sources    int            `json:"sources"`
	ByClass    map[string]int `json:"by_class"`
	ByStage    map[string]int `json:"by_stage"`
	Trend      []Bucket       `json:"trend"`
	BucketSecs int            `json:"bucket_seconds"`
	Countries  []CountryCount `json:"countries"`
	Features   []NamedCount   `json:"features"`
	Owasp      []OwaspCount   `json:"owasp"`
	Surfaces   int            `json:"surfaces"`
	Cost       Cost           `json:"cost"`
	Held       []HeldRow      `json:"held"`
}

// Normalize replaces nil slices and maps so JSON encodes empty collections
// instead of null. The dashboard calls map() on these fields.
func (o *Overview) Normalize() {
	if o.ByClass == nil {
		o.ByClass = map[string]int{}
	}
	if o.ByStage == nil {
		o.ByStage = map[string]int{}
	}
	if o.Trend == nil {
		o.Trend = []Bucket{}
	}
	if o.Countries == nil {
		o.Countries = []CountryCount{}
	}
	if o.Features == nil {
		o.Features = []NamedCount{}
	}
	if o.Owasp == nil {
		o.Owasp = []OwaspCount{}
	}
	if o.Held == nil {
		o.Held = []HeldRow{}
	}
}

// HeldRow is one source's share of the window's tarpit delay.
type HeldRow struct {
	IP          string `json:"ip"`
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Flag        string `json:"flag,omitempty"`
	HeldSeconds int64  `json:"held_seconds"`
	HeldMs      int64  `json:"held_ms"`
	Requests    int    `json:"requests"`
	Class       string `json:"class,omitempty"`
	AgentType   string `json:"agent_type,omitempty"`
	Stage       string `json:"stage,omitempty"`
	Behavior    string `json:"behavior,omitempty"`
}

// OwaspCount is how many events in the window were labelled as one OWASP class.
type OwaspCount struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Technique string `json:"technique,omitempty"`
	Count     int    `json:"count"`
}

type SourceFilter struct {
	Range    Range
	Q        string
	IP       string // exact match when set
	Class    string // "", ai_agent, likely_ai_agent, scanner, unknown
	Sort     string // score | recent | held | requests
	Page     int
	PageSize int
}

type SourceRow struct {
	IP          string    `json:"ip"`
	Country     string    `json:"country,omitempty"`
	CountryCode string    `json:"country_code,omitempty"`
	Flag        string    `json:"flag,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Requests    int       `json:"requests"`
	Alerts      int       `json:"alerts"`
	Protocols   []string  `json:"protocols"`
	Class       string    `json:"class"`
	AgentType   string    `json:"agent_type,omitempty"`
	Stage       string    `json:"stage"`
	AgentScore  int       `json:"agent_score"`
	Signals     []string  `json:"signals"`
	UserAgent   string    `json:"user_agent,omitempty"`
	Surfaces    int       `json:"surfaces"`
	Cost        Cost      `json:"cost"`
	// Spark is the per-bucket request count over the window, for a sparkline.
	Spark []int `json:"spark,omitempty"`
}

type SourcePage struct {
	Total int         `json:"total"`
	Page  int         `json:"page"`
	Size  int         `json:"size"`
	Rows  []SourceRow `json:"rows"`
	// Counts per class over the whole filtered window (ignoring Class), for the
	// filter tabs.
	ByClass map[string]int `json:"by_class"`
}

// StageReached is one rung of the attack chain: the first event at which the
// source reached a stage.
type StageReached struct {
	Stage   string    `json:"stage"`
	At      time.Time `json:"at"`
	EventID string    `json:"event_id"`
	Summary string    `json:"summary"`
}

// Step is one request in the source's trail, with what the honeypot answered
// and what it cost.
type Step struct {
	Time        time.Time `json:"time"`
	EventID     string    `json:"event_id"`
	Protocol    string    `json:"protocol"`
	Surface     string    `json:"surface,omitempty"`
	Method      string    `json:"method,omitempty"`
	URI         string    `json:"uri,omitempty"`
	Lure        string    `json:"lure,omitempty"`
	Level       string    `json:"level,omitempty"`
	AlertReason string    `json:"alert_reason,omitempty"`
	OwaspID     string    `json:"owasp_id,omitempty"`
	OwaspName   string    `json:"owasp_name,omitempty"`
	AttackType  string    `json:"attack_type,omitempty"`
	Stage       string    `json:"stage,omitempty"`
	RespStatus  int       `json:"resp_status,omitempty"`
	ReqBytes    int       `json:"req_bytes"`
	RespBytes   int       `json:"resp_bytes"`
	HeldMs      int64     `json:"held_ms"`
	// LLMOutcome is set when a model-backed route answered this step.
	LLMOutcome string `json:"llm_outcome,omitempty"`
	// CumHeldSeconds / CumHeldMs / CumTokens give the running total after this
	// step, which is what the consumption curve plots. Milliseconds keep a
	// sub-second hold visible; seconds stay for older readers.
	CumHeldSeconds int64 `json:"cum_held_seconds"`
	CumHeldMs      int64 `json:"cum_held_ms"`
	CumTokens      int64 `json:"cum_tokens"`
}

type SourceDetail struct {
	SourceRow
	Chain      []StageReached `json:"chain"`
	Steps      []Step         `json:"steps"`
	Curve      []Step         `json:"curve"`
	Truncated  bool           `json:"truncated"`
	StepsTotal int            `json:"steps_total"`
	StepPage   int            `json:"step_page"`
	StepSize   int            `json:"step_size"`
	Hourly     []Bucket       `json:"hourly"`
	TopLures   []NamedCount   `json:"top_lures"`
}

// StepWindow normalizes a request-chain page. page <= 0 means the last page.
func StepWindow(page, size, total int) (int, int, int, int) {
	if size <= 0 {
		size = 40
	}
	if size > 100 {
		size = 100
	}
	pages := 1
	if total > 0 {
		pages = (total + size - 1) / size
	}
	if page <= 0 || page > pages {
		page = pages
	}
	start := (page - 1) * size
	end := start + size
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	return page, size, start, end
}

// SampleCurve keeps the consumption chart readable when a source has a long trail.
func SampleCurve(steps []Step) []Step {
	const max = 240
	if len(steps) <= max {
		return steps
	}
	out := make([]Step, 0, max)
	for i := 0; i < max; i++ {
		out = append(out, steps[i*(len(steps)-1)/(max-1)])
	}
	return out
}

type EventFilter struct {
	Range    Range
	Q        string
	Source   string
	Level    string // "", "alert", "noise"
	Protocol string
	Surface  string
	Owasp    string
	Page     int
	PageSize int
}

type EventRow struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Protocol    string    `json:"protocol"`
	Source      string    `json:"source"`
	Country     string    `json:"country,omitempty"`
	CountryCode string    `json:"country_code,omitempty"`
	Flag        string    `json:"flag,omitempty"`
	Surface     string    `json:"surface,omitempty"`
	Method      string    `json:"method,omitempty"`
	URI         string    `json:"uri,omitempty"`
	Level       string    `json:"level,omitempty"`
	AlertReason string    `json:"alert_reason,omitempty"`
	OwaspID     string    `json:"owasp_id,omitempty"`
	OwaspName   string    `json:"owasp_name,omitempty"`
	AttackType  string    `json:"attack_type,omitempty"`
	Class       string    `json:"class,omitempty"`
	AgentType   string    `json:"agent_type,omitempty"`
	Stage       string    `json:"stage,omitempty"`
	RespStatus  int       `json:"resp_status,omitempty"`
	RespBytes   int       `json:"resp_bytes"`
	HeldMs      int64     `json:"held_ms"`
}

type EventPage struct {
	Total int        `json:"total"`
	Page  int        `json:"page"`
	Size  int        `json:"size"`
	Rows  []EventRow `json:"rows"`
}

type ExchangeInfo struct {
	RespStatus    int    `json:"resp_status"`
	ReqBytes      int    `json:"req_bytes"`
	RespBytes     int    `json:"resp_bytes"`
	HeldMs        int64  `json:"held_ms"`
	EstTokens     int    `json:"est_tokens"`
	RespPreview   string `json:"resp_preview,omitempty"`
	RespTruncated bool   `json:"resp_truncated,omitempty"`
	tracer.ModelFacts
}

// ExchangeOf copies a stored exchange into the API shape.
func ExchangeOf(x tracer.Exchange) *ExchangeInfo {
	return &ExchangeInfo{
		RespStatus: x.RespStatus, ReqBytes: x.ReqBytes, RespBytes: x.RespBytes, HeldMs: x.HeldMs,
		EstTokens: tracer.EstimateTokens(x.RespBytes), RespPreview: x.RespPreview, RespTruncated: x.RespTruncated,
		ModelFacts: x.Model,
	}
}

type EventDetail struct {
	EventRow
	Exchange *ExchangeInfo   `json:"exchange,omitempty"`
	Raw      json.RawMessage `json:"raw"`
}

type SurfaceRow struct {
	Surface  string       `json:"surface"`
	Protocol string       `json:"protocol"`
	Requests int          `json:"requests"`
	Alerts   int          `json:"alerts"`
	Sources  int          `json:"sources"`
	Cost     Cost         `json:"cost"`
	TopLures []NamedCount `json:"top_lures,omitempty"`
}

// Clamp normalises paging inputs.
func ClampPage(page, size, def, max int) (int, int) {
	if size <= 0 {
		size = def
	}
	if size > max {
		size = max
	}
	if page < 1 {
		page = 1
	}
	return page, size
}

// BucketFor picks a "nice" bucket width for a trend chart over r, aiming for
// 24-60 points.
func BucketFor(r Range) time.Duration {
	span := r.To.Sub(r.From)
	steps := []time.Duration{time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute,
		time.Hour, 3 * time.Hour, 6 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour}
	for _, s := range steps {
		if span/s <= 60 {
			return s
		}
	}
	return 7 * 24 * time.Hour
}

// FillBuckets zero-fills a sparse series so charts have no gaps.
func FillBuckets(r Range, step time.Duration, got map[int64]Bucket) []Bucket {
	start := r.From.Truncate(step)
	var out []Bucket
	for t := start; t.Before(r.To); t = t.Add(step) {
		b, ok := got[t.Unix()]
		if !ok {
			b = Bucket{}
		}
		b.T = t
		out = append(out, b)
	}
	return out
}
