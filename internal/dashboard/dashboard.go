// Package dashboard exposes a small authenticated web UI for viewing recent
// honeypot events. It is bound to the address configured in
// core.dashboard.address, rejects requests from IPs outside
// core.dashboard.allowedIps, and requires a single username/password login.
//
// The console is a static single-page app (embedded under web/) that reads the
// /api/v2 endpoints, which are served from an insight.Repository: PostgreSQL
// when a database is configured, otherwise an in-memory fallback. The older
// /api/{events,stats,sessions,ips} endpoints remain for existing integrations.
// The CSP forbids inline script and style, so attacker-controlled data cannot
// execute even if it were ever rendered unescaped.
package dashboard

import (
	"compress/gzip"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edgeview/edgeview/v3/internal/geo"
	"github.com/edgeview/edgeview/v3/internal/insight"
	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"golang.org/x/crypto/bcrypt"

	log "github.com/sirupsen/logrus"
)

const (
	sessionCookieName = "edgeview_dashboard"
	sessionTTL        = 24 * time.Hour
)

// Server is the dashboard HTTP server. It is safe to construct with New and
// start with Start; Close shuts it down.
type Server struct {
	config            parser.Dashboard
	allowedNets       []*net.IPNet
	allowedIPs        []string
	username          string
	password          string
	passHash          string
	apiTokenHash      string
	apiTokenPrefix    string
	apiTokenCreatedAt string
	envAPITokenHash   string
	accessMu          sync.RWMutex

	mu       sync.Mutex
	sessions map[string]time.Time

	failMu sync.Mutex
	fails  map[string]*loginFailures

	httpServer *http.Server

	repo insight.Repository
	meta Meta
	v2   *v2State
}

// New validates the dashboard configuration and builds a Server. allowedIps
// entries may be bare IPs or CIDRs; invalid entries are an error so a typo
// cannot silently widen access.
func New(config parser.Dashboard) (*Server, error) {
	s := &Server{
		config:   config,
		username: config.Username,
		password: config.Password,
		sessions: make(map[string]time.Time),
		fails:    make(map[string]*loginFailures),
		v2:       newV2State(),
	}

	nets, normalized, err := parseAllowed(config.AllowedIPs)
	if err != nil {
		return nil, err
	}
	s.allowedNets = nets
	s.allowedIPs = normalized
	s.loadAccess()
	s.loadEnvAPIToken()

	return s, nil
}

// Start begins serving on config.Address in a background goroutine.
func (s *Server) Start() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/logout", s.handleLogout)
	mux.HandleFunc("/api/events", s.requireAuth(s.handleEvents))
	mux.HandleFunc("/api/stats", s.requireAuth(s.handleStats))
	mux.HandleFunc("/api/sessions", s.requireAuth(s.handleSessions))
	mux.HandleFunc("/api/ips", s.requireAuth(s.handleIPs))
	mux.Handle("/static/", staticHandler())
	s.registerV2(mux)
	mux.HandleFunc("/api/v1/intel/ips", s.handleIntelIPs)
	mux.HandleFunc("/", s.requireAuth(s.handleIndex))

	handler := s.ipWhitelist(securityHeaders(gzipMiddleware(mux)))

	listener, err := net.Listen("tcp", s.config.Address)
	if err != nil {
		return fmt.Errorf("dashboard listen on %s: %w", s.config.Address, err)
	}

	s.httpServer = &http.Server{
		Addr:              listener.Addr().String(),
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	log.Infof("Dashboard listening on %s", listener.Addr().String())
	go func() {
		if err := s.httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Errorf("Dashboard server error: %s", err.Error())
		}
	}()
	return nil
}

// Addr returns the actual address the server is listening on (useful when the
// configured address is ":0" for an ephemeral port in tests).
func (s *Server) Addr() string {
	if s.httpServer != nil {
		return s.httpServer.Addr
	}
	return s.config.Address
}

// Close shuts the dashboard server down.
func (s *Server) Close() error {
	if s.httpServer != nil {
		return s.httpServer.Close()
	}
	return nil
}

// ipWhitelist rejects requests whose source IP is outside allowedNets. It runs
// before authentication so unauthorized IPs never even reach the login page.
func (s *Server) ipWhitelist(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.hasAllowlist() && !s.clientAllowed(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) hasAllowlist() bool {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	return len(s.allowedNets) > 0
}

func (s *Server) clientAllowed(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return s.ipAllowed(host)
}

func (s *Server) ipAllowed(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	for _, n := range s.allowedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		next(w, r)
	}
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[c.Value]
	if !ok || time.Now().After(exp) {
		delete(s.sessions, c.Value)
		return false
	}
	return true
}

func (s *Server) newSession(w http.ResponseWriter) {
	token := randomToken()
	s.mu.Lock()
	s.sessions[token] = time.Now().Add(sessionTTL)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (s *Server) credentialsMatch(username, password string) bool {
	s.accessMu.RLock()
	hash := s.passHash
	plain := s.password
	user := s.username
	s.accessMu.RUnlock()
	uMatch := subtle.ConstantTimeCompare([]byte(username), []byte(user))
	if hash != "" {
		pMatch := 0
		if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil {
			pMatch = 1
		}
		return uMatch&pMatch == 1
	}
	pMatch := subtle.ConstantTimeCompare([]byte(password), []byte(plain))
	return uMatch&pMatch == 1
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, renderLogin(""))
	case http.MethodPost:
		ip := clientHost(r)
		if s.loginBlocked(ip) {
			http.Error(w, "too many failed logins, try again later", http.StatusTooManyRequests)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if s.credentialsMatch(r.PostFormValue("username"), r.PostFormValue("password")) {
			s.loginSucceeded(ip)
			s.newSession(w)
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		s.loginFailed(ip)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, renderLogin("用户名或密码错误"))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexPage)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	// By default only high-value attack/scan events are surfaced. Pass
	// ?all=1 to include ordinary traffic (noise) as well.
	showAll := r.URL.Query().Get("all") == "1"
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}

	events := tracer.SnapshotEvents()
	if !showAll {
		alerts := make([]tracer.Event, 0, len(events))
		for _, e := range events {
			if eventIsAlert(e) {
				alerts = append(alerts, e)
			}
		}
		events = alerts
	}
	if q != "" {
		filtered := make([]tracer.Event, 0, len(events))
		for _, e := range events {
			if eventMatches(e, q) {
				filtered = append(filtered, e)
			}
		}
		events = filtered
	}
	if limit > 0 && limit < len(events) {
		events = events[:limit]
	}

	views := make([]eventView, 0, len(events))
	for _, e := range events {
		c := geo.Lookup(e.SourceIp)
		views = append(views, eventView{
			Event:       e,
			Country:     c.Name,
			CountryCode: c.Code,
			Flag:        c.Flag,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"count":  len(views),
		"events": views,
	})
}

// sessionView is a profiled source with its resolved country.
type sessionView struct {
	tracer.SessionSummary
	Country string `json:"country,omitempty"`
	Flag    string `json:"flag,omitempty"`
}

// handleSessions lists per-source session profiles (stage reached, AI-agent
// score and class). By default only sources classified as an AI agent, a likely
// AI agent or a scanner are returned; ?all=1 includes unclassified sources.
// ?limit=N caps the list (default 50, max 500).
func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	showAll := r.URL.Query().Get("all") == "1"
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 500 {
		limit = 500
	}

	views := make([]sessionView, 0, limit)
	for _, sum := range tracer.SnapshotSessions() {
		if !showAll && sum.Class == tracer.ClassUnknown {
			continue
		}
		c := geo.Lookup(sum.Source)
		views = append(views, sessionView{SessionSummary: sum, Country: c.Name, Flag: c.Flag})
		if len(views) >= limit {
			break
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"count":    len(views),
		"sessions": views,
	})
}

// eventView wraps a tracer event with its resolved country so the dashboard
// can show a flag and English country name next to the source IP. The embedded
// Event is flattened into the JSON object, so its existing field names are
// preserved.
type eventView struct {
	tracer.Event
	Country     string `json:"country,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Flag        string `json:"flag,omitempty"`
}

// handleStats aggregates the current events into per-day hit counts and a
// per-country distribution, both respecting the same alert/noise filtering as
// the event table (?all=1 includes noise).
func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	showAll := r.URL.Query().Get("all") == "1"
	events := tracer.SnapshotEvents()
	if !showAll {
		alerts := make([]tracer.Event, 0, len(events))
		for _, e := range events {
			if eventIsAlert(e) {
				alerts = append(alerts, e)
			}
		}
		events = alerts
	}

	daily, countries := buildStats(events)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"daily":     daily,
		"countries": countries,
	})
}

// buildStats aggregates events into a per-day hit series (sorted ascending by
// date) and a per-country distribution (sorted descending by count).
func buildStats(events []tracer.Event) ([]dayStat, []countryStat) {
	daily := map[string]int{}
	countries := map[string]*countryStat{}
	for _, e := range events {
		daily[dayKey(e.DateTime)]++

		c := geo.Lookup(e.SourceIp)
		key := c.Code
		if key == "" {
			key = c.Name
		}
		if key == "" {
			key = "Unknown"
		}
		stat := countries[key]
		if stat == nil {
			stat = &countryStat{Name: c.Name, Code: c.Code, Flag: c.Flag}
			if stat.Name == "" {
				stat.Name = "Unknown"
			}
			countries[key] = stat
		}
		stat.Count++
	}

	dailyList := make([]dayStat, 0, len(daily))
	for date, count := range daily {
		dailyList = append(dailyList, dayStat{Date: date, Count: count})
	}
	sort.Slice(dailyList, func(i, j int) bool { return dailyList[i].Date < dailyList[j].Date })

	countryList := make([]countryStat, 0, len(countries))
	for _, stat := range countries {
		countryList = append(countryList, *stat)
	}
	sort.Slice(countryList, func(i, j int) bool { return countryList[i].Count > countryList[j].Count })

	return dailyList, countryList
}

type dayStat struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
}

type countryStat struct {
	Name  string `json:"country"`
	Code  string `json:"country_code,omitempty"`
	Flag  string `json:"flag,omitempty"`
	Count int    `json:"count"`
}

// dayKey extracts the "YYYY-MM-DD" date prefix from an RFC3339 timestamp.
func dayKey(dt string) string {
	if len(dt) >= 10 {
		return dt[:10]
	}
	return dt
}

// eventIsAlert reports whether an event is high-value attack/scan activity
// that should surface by default. HTTP requests rely on the classifier's
// Level field; every other protocol (SSH/TCP/TELNET/MCP) is treated as alert
// because a connection to a non-HTTP decoy port is itself an active probe.
func eventIsAlert(e tracer.Event) bool {
	return tracer.IsAlertEvent(e)
}

// eventMatches reports whether any user-visible field of the event contains q
// (case-insensitive substring).
func eventMatches(e tracer.Event, q string) bool {
	q = strings.ToLower(q)
	fields := []string{
		e.DateTime, e.RemoteAddr, e.Protocol, e.Command, e.CommandOutput,
		e.Status, e.Msg, e.User, e.Password, e.Client, e.Headers, e.Cookies,
		e.UserAgent, e.HostHTTPRequest, e.Body, e.HTTPMethod, e.RequestURI,
		e.Description, e.SourceIp, e.SourcePort, e.TLSServerName, e.Handler,
		e.AlertReason,
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// securityHeaders sets defensive headers on every dashboard response. Event
// data is attacker-controlled (it is whatever the honeypot's visitors sent), so
// besides escaping it in the page we also forbid framing, MIME sniffing and any
// network access except to the dashboard itself.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

var gzipPool = sync.Pool{
	New: func() any {
		gz, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return gz
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	bypass      bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	if code == http.StatusNoContent || code == http.StatusNotModified || (code >= 100 && code < 200) {
		g.bypass = true
		g.ResponseWriter.WriteHeader(code)
		return
	}
	h := g.Header()
	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	h.Add("Vary", "Accept-Encoding")
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if !g.wroteHeader {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(b))
		}
		g.WriteHeader(http.StatusOK)
	}
	if g.bypass {
		return g.ResponseWriter.Write(b)
	}
	if g.gz == nil {
		g.gz = gzipPool.Get().(*gzip.Writer)
		g.gz.Reset(g.ResponseWriter)
	}
	return g.gz.Write(b)
}

func (g *gzipResponseWriter) close() {
	if g.gz != nil {
		_ = g.gz.Close()
		g.gz.Reset(io.Discard)
		gzipPool.Put(g.gz)
		g.gz = nil
	}
}

// gzipMiddleware compresses text/JSON/JS/CSS responses when the client accepts
// gzip, cutting WAN dashboard load payloads by ~75-85%.
func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead || !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipResponseWriter{ResponseWriter: w}
		defer gw.close()
		next.ServeHTTP(gw, r)
	})
}

// Login throttling: after loginMaxFailures wrong attempts within loginWindow a
// source is refused for loginLockout. The table is bounded.
const (
	loginMaxFailures = 5
	loginWindow      = 10 * time.Minute
	loginLockout     = 10 * time.Minute
	loginMaxTracked  = 4096
)

type loginFailures struct {
	count       int
	first       time.Time
	lockedUntil time.Time
}

func clientHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) loginBlocked(ip string) bool {
	s.failMu.Lock()
	defer s.failMu.Unlock()
	f, ok := s.fails[ip]
	return ok && time.Now().Before(f.lockedUntil)
}

func (s *Server) loginFailed(ip string) {
	now := time.Now()
	s.failMu.Lock()
	defer s.failMu.Unlock()
	if len(s.fails) >= loginMaxTracked {
		for k, v := range s.fails {
			if now.After(v.lockedUntil) && now.Sub(v.first) > loginWindow {
				delete(s.fails, k)
			}
		}
		if len(s.fails) >= loginMaxTracked {
			s.fails = make(map[string]*loginFailures)
		}
	}
	f, ok := s.fails[ip]
	if !ok || now.Sub(f.first) > loginWindow {
		f = &loginFailures{first: now}
		s.fails[ip] = f
	}
	f.count++
	if f.count >= loginMaxFailures {
		f.lockedUntil = now.Add(loginLockout)
		f.count = 0
		f.first = now
	}
}

func (s *Server) loginSucceeded(ip string) {
	s.failMu.Lock()
	delete(s.fails, ip)
	s.failMu.Unlock()
}

// ipView is one hit source with its resolved country.
type ipView struct {
	tracer.IPRecord
	Country string `json:"country,omitempty"`
	Flag    string `json:"flag,omitempty"`
}

// handleIPs lists every distinct source that hit the honeypot with an
// alert-level event, most recently seen first. Unlike /api/events it is not
// limited by the recent-events buffer, so the count does not shrink as busy
// sources push older events out.
func (s *Server) handleIPs(w http.ResponseWriter, r *http.Request) {
	recs := tracer.SnapshotIPs()
	views := make([]ipView, 0, len(recs))
	for _, rec := range recs {
		c := geo.Lookup(rec.IP)
		views = append(views, ipView{IPRecord: rec, Country: c.Name, Flag: c.Flag})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"count": len(views),
		"ips":   views,
	})
}
