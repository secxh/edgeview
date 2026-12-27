// Package tracer is responsible for tracing the events that occur in the honeypots
package tracer

import (
	"sync"
	"time"

	"github.com/edgeview/edgeview/v3/internal/owasp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
)

const Workers = 5

// defaultMaxEvents is the number of recent events kept in memory for the
// dashboard when core.dashboard.maxEvents is not set (or <= 0).
const defaultMaxEvents = 1000

type Event struct {
	DateTime   string
	RemoteAddr string
	Protocol   string
	Command    string
	// CommandRaw is a hex-escaped (\xNN) rendering of the exact bytes the
	// client sent. It is populated only when Command's UTF-8 string form would
	// lose data (i.e. the input is not valid UTF-8, as happens with binary
	// protocols), so the original bytes remain recoverable downstream. Empty —
	// and omitted from JSON — for UTF-8 traffic, leaving existing events
	// unchanged.
	CommandRaw      string `json:",omitempty"`
	CommandOutput   string
	Status          string
	Msg             string
	ID              string
	Environ         string
	User            string
	Password        string
	Client          string
	Headers         string
	HeadersMap      map[string][]string
	Cookies         string
	UserAgent       string
	HostHTTPRequest string
	Body            string
	HTTPMethod      string
	RequestURI      string
	Description     string
	SourceIp        string
	SourcePort      string
	TLSServerName   string
	Handler         string
	// Metadata carries protocol-specific values contributed by plugins without
	// coupling the tracer to any wire protocol implementation.
	Metadata map[string]string `json:",omitempty"`
	// Level classifies the event for dashboard filtering. "alert" marks
	// high-value attack/scan activity that should surface prominently in the
	// dashboard; empty (noise) is ordinary traffic. Logging is unaffected:
	// every event is still written regardless of Level.
	Level string `json:"level,omitempty"`
	// AlertReason is a short human-readable description of which alert signal
	// fired (e.g. "扫描器UA: sqlmap", "蜜罐假凭证: /api/v1/ai", "频繁404扫描").
	// It is empty for noise events and for non-HTTP protocols.
	AlertReason string `json:"alert_reason,omitempty"`
	// OwaspID / OwaspName / AttackType label the OWASP Top 10 class of
	// vulnerability this event appears to probe. Empty when no specific
	// attempt was recognised. The label describes the attempt, not a
	// confirmed weakness.
	OwaspID    string `json:"owasp_id,omitempty"`
	OwaspName  string `json:"owasp_name,omitempty"`
	AttackType string `json:"attack_type,omitempty"`
}

type (
	Protocol int
	Status   int
)

const (
	HTTP Protocol = iota
	SSH
	TCP
	MCP
	TELNET
)

func (protocol Protocol) String() string {
	return [...]string{"HTTP", "SSH", "TCP", "MCP", "TELNET"}[protocol]
}

// ProtocolFromString converts a lowercase protocol name to its Protocol constant.
func ProtocolFromString(s string) (Protocol, bool) {
	switch s {
	case "http":
		return HTTP, true
	case "ssh":
		return SSH, true
	case "tcp":
		return TCP, true
	case "mcp":
		return MCP, true
	case "telnet":
		return TELNET, true
	default:
		return 0, false
	}
}

const (
	Start Status = iota
	End
	Stateless
	Interaction
)

func (status Status) String() string {
	return [...]string{"Start", "End", "Stateless", "Interaction"}[status]
}

type Strategy func(event Event)

type Tracer interface {
	TraceEvent(event Event)
}

type tracer struct {
	strategy          Strategy
	eventsChan        chan Event
	eventsTotal       prometheus.Counter
	eventsSSHTotal    prometheus.Counter
	eventsTCPTotal    prometheus.Counter
	eventsHTTPTotal   prometheus.Counter
	eventsMCPTotal    prometheus.Counter
	eventsTelnetTotal prometheus.Counter

	strategyMutex sync.RWMutex

	// recentEvents keeps the latest events in memory so the dashboard can list
	// and search them without parsing the log file. Bounded by maxEvents.
	eventsMu     sync.RWMutex
	recentEvents []Event
	maxEvents    int

	// profiles aggregates events per source into session profiles (stage, agent
	// score, class) that are written back into each event's Metadata.
	profiles *profiler

	// ips remembers every source that produced an alert-level event, independent
	// of the bounded recentEvents buffer.
	ips *ipRegistry
}

var lock = &sync.Mutex{}
var singleton *tracer

func GetInstance(defaultStrategy Strategy) *tracer {
	if singleton == nil {
		lock.Lock()
		defer lock.Unlock()
		// This is to prevent expensive lock operations every time the GetInstance method is called
		if singleton == nil {
			singleton = &tracer{
				strategy:   defaultStrategy,
				eventsChan: make(chan Event, Workers),
				eventsTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "edgeview",
					Name:      "events_total",
					Help:      "The total number of events",
				}),
				eventsSSHTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "edgeview",
					Name:      "ssh_events_total",
					Help:      "The total number of SSH events",
				}),
				eventsTCPTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "edgeview",
					Name:      "tcp_events_total",
					Help:      "The total number of TCP events",
				}),
				eventsHTTPTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "edgeview",
					Name:      "http_events_total",
					Help:      "The total number of HTTP events",
				}),
				eventsMCPTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "edgeview",
					Name:      "mcp_events_total",
					Help:      "The total number of MCP events",
				}),
				eventsTelnetTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "edgeview",
					Name:      "telnet_events_total",
					Help:      "The total number of TELNET events",
				}),
				maxEvents: defaultMaxEvents,
				profiles:  newProfiler(),
				ips:       newIPRegistry(),
			}

			for i := 0; i < Workers; i++ {
				go func(i int) {
					log.Debug("Trace worker: ", i)
					for event := range singleton.eventsChan {
						singleton.GetStrategy()(event)
					}
				}(i)
			}
		}
	}

	return singleton
}

func (tracer *tracer) SetStrategy(strategy Strategy) {
	tracer.strategyMutex.Lock()
	defer tracer.strategyMutex.Unlock()
	tracer.strategy = strategy
}

func (tracer *tracer) GetStrategy() Strategy {
	tracer.strategyMutex.RLock()
	defer tracer.strategyMutex.RUnlock()
	return tracer.strategy
}

// EnsureOWASP labels an event with the vulnerability class it appears to
// probe, unless a label is already present. Safe to call on historical events
// replayed from the log.
func EnsureOWASP(e *Event) {
	if e == nil || e.OwaspID != "" {
		return
	}
	f := owasp.Classify(owasp.Input{
		Protocol: e.Protocol, Method: e.HTTPMethod, URI: e.RequestURI, Body: e.Body,
		Command: e.Command, UserAgent: e.UserAgent, AlertReason: e.AlertReason,
		Headers: e.Headers, Handler: e.Handler, User: e.User, Password: e.Password, Msg: e.Msg,
	})
	e.OwaspID, e.OwaspName, e.AttackType = f.ID, f.Name, f.Technique
}

func (tracer *tracer) TraceEvent(event Event) {
	event.DateTime = time.Now().UTC().Format(time.RFC3339)

	if tracer.profiles != nil {
		event = tracer.profiles.observe(event)
	}
	EnsureOWASP(&event)

	tracer.storeEvent(event)
	tracer.observeIP(event)
	emitEvent(event)
	if x, ok := exchangeFromEvent(event); ok {
		if tracer.profiles != nil {
			tracer.profiles.observeExchange(x)
		}
		emitExchange(x)
	}

	tracer.eventsChan <- event

	tracer.updatePrometheusCounters(event.Protocol)
}

func (tracer *tracer) observeIP(e Event) {
	if tracer.ips != nil && IsAlertEvent(e) {
		tracer.ips.observe(sourceOf(e), e.DateTime)
	}
}

// storeEvent appends the event to the in-memory ring buffer used by the
// dashboard. It runs before the event is handed to the async trace workers so
// the dashboard sees events even if a worker strategy is slow.
func (tracer *tracer) storeEvent(event Event) {
	tracer.eventsMu.Lock()
	defer tracer.eventsMu.Unlock()

	tracer.recentEvents = append(tracer.recentEvents, event)
	if overflow := len(tracer.recentEvents) - tracer.maxEvents; overflow > 0 {
		tracer.recentEvents = tracer.recentEvents[overflow:]
	}
}

// SetMaxEvents bounds the in-memory ring buffer size. Values <= 0 keep the
// current bound.
func (tracer *tracer) SetMaxEvents(n int) {
	if n <= 0 {
		return
	}
	tracer.eventsMu.Lock()
	defer tracer.eventsMu.Unlock()
	tracer.maxEvents = n
	if overflow := len(tracer.recentEvents) - tracer.maxEvents; overflow > 0 {
		tracer.recentEvents = tracer.recentEvents[overflow:]
	}
}

// RecentEvents returns a copy of the buffered events, newest first. It is safe
// for concurrent use by the dashboard.
func (tracer *tracer) RecentEvents() []Event {
	tracer.eventsMu.RLock()
	defer tracer.eventsMu.RUnlock()

	out := make([]Event, len(tracer.recentEvents))
	for i, e := range tracer.recentEvents {
		out[len(tracer.recentEvents)-1-i] = e
	}
	return out
}

func (tracer *tracer) updatePrometheusCounters(protocol string) {
	switch protocol {
	case HTTP.String():
		tracer.eventsHTTPTotal.Inc()
	case SSH.String():
		tracer.eventsSSHTotal.Inc()
	case TCP.String():
		tracer.eventsTCPTotal.Inc()
	case MCP.String():
		tracer.eventsMCPTotal.Inc()
	case TELNET.String():
		tracer.eventsTelnetTotal.Inc()
	}
	tracer.eventsTotal.Inc()
}

// SnapshotEvents returns the recent events (newest first) retained in memory
// by the singleton tracer, or nil if it has not been initialized yet. The
// dashboard uses this to list and search hits without parsing log files.
func SnapshotEvents() []Event {
	if singleton == nil {
		return nil
	}
	return singleton.RecentEvents()
}

// SnapshotSessions returns the per-source session profiles (stage, agent score,
// class), highest agent score first. Safe for concurrent use.
func SnapshotSessions() []SessionSummary {
	if singleton == nil || singleton.profiles == nil {
		return nil
	}
	return singleton.profiles.snapshot()
}

// BoundRecentEvents sets the max number of recent events retained in memory by
// the singleton tracer. Values <= 0 are ignored.
func BoundRecentEvents(n int) {
	if singleton != nil {
		singleton.SetMaxEvents(n)
	}
}
