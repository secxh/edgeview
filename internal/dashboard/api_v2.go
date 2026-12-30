package dashboard

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edgeview/edgeview/v3/internal/insight"
	"github.com/edgeview/edgeview/v3/internal/tracer"
)

// Meta describes the storage backend to the UI.
type Meta struct {
	RetentionDays int
	Version       string
}

// SetRepository wires the read model behind /api/v2. Call before Start.
func (s *Server) SetRepository(repo insight.Repository, meta Meta) {
	s.repo = repo
	s.meta = meta
}

const (
	queryTimeout   = 20 * time.Second
	maxConcurrent  = 8
	cacheTTL       = 8 * time.Second
	cacheMaxEntry  = 256
	maxExportRows  = 10000
	exportPageSize = 200
)

type cacheEntry struct {
	at   time.Time
	body []byte
}

type v2State struct {
	sem     chan struct{}
	cacheMu sync.Mutex
	cache   map[string]cacheEntry
}

func newV2State() *v2State {
	return &v2State{sem: make(chan struct{}, maxConcurrent), cache: map[string]cacheEntry{}}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, insight.ErrNotReady):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "database_not_ready"})
	case errors.Is(err, context.DeadlineExceeded):
		writeJSON(w, http.StatusGatewayTimeout, map[string]string{"error": "query_timeout"})
	default:
		// Never echo database errors to the client.
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
	}
}

// api wraps a v2 handler: GET only, JSON 401 (not a login redirect), a
// concurrency cap protecting the database, a query timeout, and a short cache
// so several open dashboards do not multiply load.
func (s *Server) api(cache bool, h func(ctx context.Context, q url.Values) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if s.repo == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "analytics_disabled"})
			return
		}
		key := r.URL.Path + "?" + r.URL.Query().Encode()
		if cache {
			if body, ok := s.v2.cached(key); ok {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(body)
				return
			}
		}
		select {
		case s.v2.sem <- struct{}{}:
			defer func() { <-s.v2.sem }()
		default:
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "busy"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
		defer cancel()
		out, err := h(ctx, r.URL.Query())
		if err != nil {
			writeErr(w, err)
			return
		}
		if out == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
			return
		}
		body, err := json.Marshal(out)
		if err != nil {
			writeErr(w, err)
			return
		}
		if cache {
			s.v2.store(key, body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

func (c *v2State) cached(key string) ([]byte, bool) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	e, ok := c.cache[key]
	if !ok || time.Since(e.at) > cacheTTL {
		return nil, false
	}
	return e.body, true
}

func (c *v2State) store(key string, body []byte) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if len(c.cache) >= cacheMaxEntry {
		for k, e := range c.cache {
			if time.Since(e.at) > cacheTTL {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= cacheMaxEntry {
			c.cache = map[string]cacheEntry{}
		}
	}
	c.cache[key] = cacheEntry{at: time.Now(), body: body}
}

func atoi(v string, def int) int {
	if n, err := strconv.Atoi(v); err == nil {
		return n
	}
	return def
}

func rangeOf(q url.Values) insight.Range {
	return insight.ParseRange(q.Get("range"), time.Now())
}

var validClasses = map[string]bool{"ai_agent": true, "likely_ai_agent": true, "scanner": true, "unknown": true}

func classOf(q url.Values) string {
	if c := q.Get("class"); validClasses[c] {
		return c
	}
	return ""
}

// clip bounds user-supplied search text.
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Server) registerV2(mux *http.ServeMux) {
	mux.HandleFunc("/api/v2/settings", s.handleSettings)
	mux.HandleFunc("/api/v2/settings/logo", s.handleSettingsLogo)
	mux.HandleFunc("/api/v2/settings/llm-check", s.handleSettingsLLMCheck)
	mux.HandleFunc("/api/v2/settings/password", s.handleSettingsPassword)
	mux.HandleFunc("/api/v2/settings/allowlist", s.handleSettingsAllowlist)
	mux.HandleFunc("/api/v2/settings/api-token", s.handleSettingsAPIToken)
	mux.HandleFunc("/api/v2/meta", s.api(false, func(ctx context.Context, q url.Values) (any, error) {
		ready := true
		if rr, ok := s.repo.(interface{ Ready() bool }); ok {
			ready = rr.Ready()
		}
		return map[string]any{
			"storage":        s.repo.Kind(),
			"ready":          ready,
			"retention_days": s.meta.RetentionDays,
			"version":        s.meta.Version,
			"server_time":    time.Now().UTC(),
			"stages":         tracer.StageNames(),
		}, nil
	}))
	mux.HandleFunc("/api/v2/overview", s.api(true, func(ctx context.Context, q url.Values) (any, error) {
		return s.repo.Overview(ctx, rangeOf(q))
	}))
	mux.HandleFunc("/api/v2/sources", s.api(true, func(ctx context.Context, q url.Values) (any, error) {
		return s.repo.Sources(ctx, insight.SourceFilter{
			Range: rangeOf(q), Q: clip(q.Get("q"), 100), Class: classOf(q), Sort: q.Get("sort"),
			Page: atoi(q.Get("page"), 1), PageSize: atoi(q.Get("size"), 30),
		})
	}))
	mux.HandleFunc("/api/v2/sources/", func(w http.ResponseWriter, r *http.Request) {
		ip := strings.TrimPrefix(r.URL.Path, "/api/v2/sources/")
		s.api(true, func(ctx context.Context, q url.Values) (any, error) {
			size := atoi(q.Get("size"), 0)
			if size == 0 {
				size = atoi(q.Get("limit"), 40)
			}
			d, ok, err := s.repo.SourceDetail(ctx, ip, rangeOf(q), atoi(q.Get("page"), 0), size)
			if err != nil || !ok {
				return nil, err
			}
			return d, nil
		})(w, r)
	})
	mux.HandleFunc("/api/v2/events", s.api(false, func(ctx context.Context, q url.Values) (any, error) {
		return s.repo.Events(ctx, s.eventFilter(q))
	}))
	mux.HandleFunc("/api/v2/events/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/v2/events/")
		s.api(false, func(ctx context.Context, q url.Values) (any, error) {
			d, ok, err := s.repo.Event(ctx, id)
			if err != nil || !ok {
				return nil, err
			}
			return d, nil
		})(w, r)
	})
	mux.HandleFunc("/api/v2/surfaces", s.api(true, func(ctx context.Context, q url.Values) (any, error) {
		rows, err := s.repo.Surfaces(ctx, rangeOf(q))
		if err != nil {
			return nil, err
		}
		return map[string]any{"surfaces": rows}, nil
	}))
	mux.HandleFunc("/api/v2/export/ips", s.handleExportIPs)
	mux.HandleFunc("/api/v2/export/events.csv", s.handleExportEvents)
}

func (s *Server) eventFilter(q url.Values) insight.EventFilter {
	f := insight.EventFilter{
		Range: rangeOf(q), Q: clip(q.Get("q"), 100), Source: clip(q.Get("source"), 64),
		Protocol: clip(q.Get("protocol"), 16), Surface: clip(q.Get("surface"), 100),
		Owasp: clip(q.Get("owasp"), 16),
		Page:  atoi(q.Get("page"), 1), PageSize: atoi(q.Get("size"), 50),
	}
	if l := q.Get("level"); l == "alert" || l == "noise" {
		f.Level = l
	}
	return f
}

// handleExportIPs returns every hit source in the window, comma separated
// (text/plain) ready to paste into a blocklist, or JSON with ?format=json.
func (s *Server) handleExportIPs(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthenticated(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if s.repo == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "analytics_disabled"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	q := r.URL.Query()
	ips, err := s.repo.HitIPs(ctx, rangeOf(q), classOf(q))
	if err != nil {
		writeErr(w, err)
		return
	}
	if q.Get("format") == "json" {
		writeJSON(w, http.StatusOK, map[string]any{"count": len(ips), "ips": ips})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(strings.Join(ips, ",")))
}

// csvSafe defuses spreadsheet formula injection: every cell here is
// attacker-controlled.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) handleExportEvents(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthenticated(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if s.repo == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "analytics_disabled"})
		return
	}
	select {
	case s.v2.sem <- struct{}{}:
		defer func() { <-s.v2.sem }()
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "busy"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*queryTimeout)
	defer cancel()

	f := s.eventFilter(r.URL.Query())
	f.PageSize = exportPageSize
	f.Page = 1
	first, err := s.repo.Events(ctx, f)
	if err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="edgeview-events.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"time", "event_id", "protocol", "source", "country", "surface", "method", "uri", "level",
		"alert_reason", "type_id", "attack_type", "class", "stage", "resp_status", "resp_bytes", "held_ms", "agent_type"})
	written := 0
	page := first
	for {
		for _, e := range page.Rows {
			_ = cw.Write([]string{e.Time.UTC().Format(time.RFC3339), e.ID, e.Protocol, e.Source, csvSafe(e.Country),
				csvSafe(e.Surface), csvSafe(e.Method), csvSafe(e.URI), e.Level, csvSafe(e.AlertReason), csvSafe(e.OwaspID), csvSafe(e.AttackType), e.Class, e.Stage,
				strconv.Itoa(e.RespStatus), strconv.Itoa(e.RespBytes), strconv.FormatInt(e.HeldMs, 10), csvSafe(e.AgentType)})
			written++
		}
		if written >= maxExportRows || written >= page.Total || len(page.Rows) == 0 {
			break
		}
		f.Page++
		if page, err = s.repo.Events(ctx, f); err != nil {
			break
		}
	}
	cw.Flush()
}
