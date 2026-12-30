package dashboard

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/edgeview/edgeview/v3/internal/insight"
)

type intelIPItem struct {
	IP          string    `json:"ip"`
	Country     string    `json:"country"`
	CountryCode string    `json:"country_code"`
	Class       string    `json:"class"`
	AgentType   string    `json:"agent_type,omitempty"`
	AgentScore  int       `json:"agent_score"`
	Stage       string    `json:"stage"`
	Features    []string  `json:"features"`
	Protocols   []string  `json:"protocols"`
	UserAgent   string    `json:"user_agent,omitempty"`
	Requests    int       `json:"requests"`
	Alerts      int       `json:"alerts"`
	Surfaces    int       `json:"surfaces"`
	HeldMs      int64     `json:"held_ms"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
}

type intelIPResponse struct {
	SchemaVersion string          `json:"schema_version"`
	GeneratedAt   time.Time       `json:"generated_at"`
	NextSince     time.Time       `json:"next_since"`
	Window        insight.Range   `json:"window"`
	Pagination    intelPagination `json:"pagination"`
	Items         []intelIPItem   `json:"items"`
}

type intelPagination struct {
	Page    int  `json:"page"`
	Size    int  `json:"size"`
	Total   int  `json:"total"`
	HasMore bool `json:"has_more"`
}

const (
	intelDefaultSize = 100
	intelMaxSize     = 500
	intelRepoPage    = 100
	intelMaxScan     = 2000
)

func parseIntelRange(sinceRaw, rangeRaw string, now time.Time) (insight.Range, bool) {
	sinceRaw = strings.TrimSpace(sinceRaw)
	if sinceRaw == "" {
		return insight.ParseRange(rangeRaw, now), true
	}
	switch sinceRaw {
	case "1h", "6h", "24h", "7d", "30d", "90d", "all":
		return insight.ParseRange(sinceRaw, now), true
	}
	if d, err := time.ParseDuration(sinceRaw); err == nil && d > 0 && d <= 366*24*time.Hour {
		return insight.Range{From: now.Add(-d), To: now.Add(time.Second)}, true
	}
	if strings.HasSuffix(sinceRaw, "d") {
		if days, err := strconv.Atoi(strings.TrimSuffix(sinceRaw, "d")); err == nil && days > 0 && days <= 366 {
			return insight.Range{From: now.Add(-time.Duration(days) * 24 * time.Hour), To: now.Add(time.Second)}, true
		}
	}
	if ts, err := time.Parse(time.RFC3339Nano, sinceRaw); err == nil {
		return insight.Range{From: ts.UTC(), To: now.Add(time.Second)}, true
	}
	if ts, err := time.Parse(time.RFC3339, sinceRaw); err == nil {
		return insight.Range{From: ts.UTC(), To: now.Add(time.Second)}, true
	}
	if sec, err := strconv.ParseInt(sinceRaw, 10, 64); err == nil && sec > 0 {
		return insight.Range{From: time.Unix(sec, 0).UTC(), To: now.Add(time.Second)}, true
	}
	return insight.Range{}, false
}

// handleIntelIPs serves GET /api/v1/intel/ips for scheduled threat-intel
// polling (SIEM / WAF / firewall blocklist sync). Authenticated via standard
// Authorization: Bearer <token> or X-API-Key: <token>.
func (s *Server) handleIntelIPs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if !s.isAPITokenValid(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="edgeview-intel"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":   "unauthorized",
			"message": "valid Authorization: Bearer <token> or X-API-Key header required",
		})
		return
	}
	if s.repo == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "analytics_disabled"})
		return
	}
	q := r.URL.Query()
	now := time.Now().UTC()
	win, ok := parseIntelRange(q.Get("since"), q.Get("range"), now)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":   "invalid_since",
			"message": "since must be RFC3339 timestamp, Unix seconds, or duration (e.g. 15m, 1h, 24h, 7d)",
		})
		return
	}

	rawClass := strings.TrimSpace(q.Get("class"))
	repoClass := ""
	aiOnly := false
	switch rawClass {
	case "":
	case "ai":
		aiOnly = true
	case "ai_agent", "likely_ai_agent", "scanner", "unknown":
		repoClass = rawClass
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":   "invalid_class",
			"message": "class must be one of ai, ai_agent, likely_ai_agent, scanner, unknown",
		})
		return
	}

	countryFilter := strings.ToUpper(strings.TrimSpace(q.Get("country")))
	minScore := atoi(q.Get("min_score"), 0)
	if minScore < 0 {
		minScore = 0
	}
	page := atoi(q.Get("page"), 1)
	if page < 1 {
		page = 1
	}
	size := atoi(q.Get("size"), 0)
	if size <= 0 {
		size = atoi(q.Get("limit"), intelDefaultSize)
	}
	if size < 1 {
		size = intelDefaultSize
	}
	if size > intelMaxSize {
		size = intelMaxSize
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

	// Fast path: no post-filtering and size <= repo page limit.
	postFilter := aiOnly || countryFilter != "" || minScore > 0
	var rows []insight.SourceRow
	total := 0
	hasMore := false

	if !postFilter && size <= intelRepoPage {
		pg, err := s.repo.Sources(ctx, insight.SourceFilter{
			Range: win, Class: repoClass, Sort: "recent", Page: page, PageSize: size,
		})
		if err != nil {
			writeErr(w, err)
			return
		}
		rows = pg.Rows
		total = pg.Total
		hasMore = page*size < total
	} else {
		// Paginate through repository pages (100 per call) and apply extra filters.
		var matched []insight.SourceRow
		scanned := 0
		for repoPage := 1; scanned < intelMaxScan; repoPage++ {
			pg, err := s.repo.Sources(ctx, insight.SourceFilter{
				Range: win, Class: repoClass, Sort: "recent", Page: repoPage, PageSize: intelRepoPage,
			})
			if err != nil {
				writeErr(w, err)
				return
			}
			for _, sr := range pg.Rows {
				if aiOnly && sr.Class != "ai_agent" && sr.Class != "likely_ai_agent" {
					continue
				}
				if countryFilter != "" && !strings.EqualFold(sr.CountryCode, countryFilter) {
					continue
				}
				if minScore > 0 && sr.AgentScore < minScore {
					continue
				}
				matched = append(matched, sr)
			}
			scanned += len(pg.Rows)
			if len(pg.Rows) < intelRepoPage || scanned >= pg.Total {
				break
			}
		}
		total = len(matched)
		start := (page - 1) * size
		if start < total {
			end := start + size
			if end > total {
				end = total
			}
			rows = matched[start:end]
			hasMore = end < total
		}
	}

	items := make([]intelIPItem, 0, len(rows))
	var maxSeen time.Time
	for _, sr := range rows {
		feats := sr.Signals
		if feats == nil {
			feats = []string{}
		}
		protos := sr.Protocols
		if protos == nil {
			protos = []string{}
		}
		country := sr.Country
		if country == "" {
			country = "Unknown"
		}
		heldMs := sr.Cost.HeldMs
		if heldMs == 0 && sr.Cost.HeldSeconds > 0 {
			heldMs = sr.Cost.HeldSeconds * 1000
		}
		items = append(items, intelIPItem{
			IP:          sr.IP,
			Country:     country,
			CountryCode: sr.CountryCode,
			Class:       sr.Class,
			AgentType:   sr.AgentType,
			AgentScore:  sr.AgentScore,
			Stage:       sr.Stage,
			Features:    feats,
			Protocols:   protos,
			UserAgent:   sr.UserAgent,
			Requests:    sr.Requests,
			Alerts:      sr.Alerts,
			Surfaces:    sr.Surfaces,
			HeldMs:      heldMs,
			FirstSeen:   sr.FirstSeen.UTC(),
			LastSeen:    sr.LastSeen.UTC(),
		})
		if sr.LastSeen.After(maxSeen) {
			maxSeen = sr.LastSeen
		}
	}

	nextSince := now
	if !maxSeen.IsZero() {
		nextSince = maxSeen.UTC().Add(time.Millisecond)
	}
	writeJSON(w, http.StatusOK, intelIPResponse{
		SchemaVersion: "1.0",
		GeneratedAt:   now,
		NextSince:     nextSince,
		Window:        win,
		Pagination: intelPagination{
			Page:    page,
			Size:    size,
			Total:   total,
			HasMore: hasMore,
		},
		Items: items,
	})
}
