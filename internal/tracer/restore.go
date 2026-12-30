package tracer

import (
	"strconv"
	"time"
)

// History restore.
//
// The recent-events buffer and the session profiles live in memory, so without
// help a container restart would blank the dashboard. Every event is also written
// to the JSON log, which survives restarts; at startup the builder replays that
// log through the two functions below. Restored events are not re-traced: they
// are not logged again, not counted in Prometheus and not sent to any backend.

// RecentCapacity returns how many recent events the singleton tracer retains,
// or 0 before the tracer exists.
func RecentCapacity() int {
	if singleton == nil {
		return 0
	}
	singleton.eventsMu.RLock()
	defer singleton.eventsMu.RUnlock()
	return singleton.maxEvents
}

// RestoreProfile folds a historical event into its source's session profile
// without storing the event. Call it for every historical event, oldest first.
func RestoreProfile(e Event) {
	if singleton == nil {
		return
	}
	singleton.observeIP(e)
	if singleton.profiles == nil {
		return
	}
	ts, err := time.Parse(time.RFC3339, e.DateTime)
	if err != nil {
		return
	}
	singleton.profiles.observeAt(e, ts)
	if x, ok := exchangeFromEvent(e); ok {
		singleton.profiles.observeExchange(x)
	}
}

// RestoreProfiled is RestoreProfile that also returns the event with any
// improved session classification or newly recognised agent type.
func RestoreProfiled(e Event) Event {
	if singleton == nil {
		return e
	}
	singleton.observeIP(e)
	if singleton.profiles == nil {
		return e
	}
	ts, err := time.Parse(time.RFC3339, e.DateTime)
	if err != nil {
		return e
	}
	enriched := singleton.profiles.observeAt(e, ts)
	if x, ok := exchangeFromEvent(e); ok {
		singleton.profiles.observeExchange(x)
	}
	return upgradeEvent(e, enriched)
}

// SessionReplayer enriches historical events that were logged before session
// profiling was added, deriving agent_class / session_stage in chronological
// order without touching the live singleton tracer.
type SessionReplayer struct {
	p *profiler
}

// NewSessionReplayer returns a standalone profiler for bulk history import.
func NewSessionReplayer() *SessionReplayer {
	return &SessionReplayer{p: newProfiler()}
}

// Observe folds e into the replayer's session state. Legacy events without
// agent_class receive derived session metadata, and older events whose derived
// classification or agent score improved under newer rules are upgraded without
// ever downgrading an already-higher stored classification.
func (r *SessionReplayer) Observe(e Event) Event {
	if r == nil || r.p == nil {
		return e
	}
	ts, err := time.Parse(time.RFC3339, e.DateTime)
	if err != nil {
		return e
	}
	return upgradeEvent(e, r.p.observeAt(e, ts))
}

func upgradeEvent(e, enriched Event) Event {
	existingClass := e.Metadata["agent_class"]
	if existingClass == "" {
		return enriched
	}
	newClass := enriched.Metadata["agent_class"]
	oldScore, _ := strconv.Atoi(e.Metadata["agent_score"])
	newScore, _ := strconv.Atoi(enriched.Metadata["agent_score"])
	if ClassRank(newClass) > ClassRank(existingClass) || (ClassRank(newClass) == ClassRank(existingClass) && newScore > oldScore) {
		return enriched
	}
	if t := enriched.Metadata["agent_type"]; t != "" && e.Metadata["agent_type"] == "" && IsAgentClass(existingClass) {
		md := make(map[string]string, len(e.Metadata)+1)
		for k, v := range e.Metadata {
			md[k] = v
		}
		md["agent_type"] = t
		e.Metadata = md
	}
	return e
}

// RestoreRecent places historical events (oldest first, exactly as they were
// logged) ahead of whatever the live buffer already holds, keeping only the
// newest RecentCapacity() of them overall.
func RestoreRecent(events []Event) {
	if singleton == nil || len(events) == 0 {
		return
	}
	singleton.eventsMu.Lock()
	defer singleton.eventsMu.Unlock()
	merged := make([]Event, 0, len(events)+len(singleton.recentEvents))
	merged = append(merged, events...)
	merged = append(merged, singleton.recentEvents...)
	if overflow := len(merged) - singleton.maxEvents; overflow > 0 {
		merged = merged[overflow:]
	}
	singleton.recentEvents = merged
}
