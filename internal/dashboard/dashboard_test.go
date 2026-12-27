package dashboard

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/tracer"
)

func TestNewConfigValidation(t *testing.T) {
	s, err := New(parser.Dashboard{
		Address:    ":9443",
		Username:   "admin",
		Password:   "pw",
		AllowedIPs: []string{"10.0.0.0/8", "1.2.3.4"},
	})
	if err != nil {
		t.Fatalf("valid config: %v", err)
	}
	if len(s.allowedNets) != 2 {
		t.Fatalf("expected 2 allowed nets, got %d", len(s.allowedNets))
	}
	// A bare IP must be normalized to a single-host CIDR and match itself.
	if !s.allowedNets[1].Contains(net.ParseIP("1.2.3.4")) {
		t.Errorf("bare IP 1.2.3.4 should be contained")
	}

	if _, err := New(parser.Dashboard{AllowedIPs: []string{"not-a-cidr"}}); err == nil {
		t.Fatalf("expected error for invalid CIDR")
	}
}

func TestClientAllowed(t *testing.T) {
	s, _ := New(parser.Dashboard{AllowedIPs: []string{"10.0.0.0/8"}})
	cases := []struct {
		remote string
		want   bool
	}{
		{"10.1.2.3:1234", true},
		{"192.168.1.1:9999", false},
	}
	for _, c := range cases {
		r := &http.Request{RemoteAddr: c.remote}
		if got := s.clientAllowed(r); got != c.want {
			t.Errorf("clientAllowed(%q) = %v, want %v", c.remote, got, c.want)
		}
	}
}

func TestIPWhitelistMiddleware(t *testing.T) {
	s, _ := New(parser.Dashboard{AllowedIPs: []string{"10.0.0.0/8"}})
	h := s.ipWhitelist(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.5:1111"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("allowed IP status = %d, want 200", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "8.8.8.8:1111"
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("disallowed IP status = %d, want 403", rr.Code)
	}
}

func TestCredentialsMatch(t *testing.T) {
	s, _ := New(parser.Dashboard{Username: "admin", Password: "s3cret"})
	if !s.credentialsMatch("admin", "s3cret") {
		t.Errorf("valid credentials should match")
	}
	if s.credentialsMatch("admin", "wrong") {
		t.Errorf("wrong password should not match")
	}
	if s.credentialsMatch("root", "s3cret") {
		t.Errorf("wrong username should not match")
	}
}

func TestEventMatches(t *testing.T) {
	e := tracer.Event{
		SourceIp:      "203.0.113.7",
		Protocol:      "HTTP",
		RequestURI:    "/wp-login.php",
		HTTPMethod:    "POST",
		Body:          "log=admin&pwd=hunter2",
		UserAgent:     "curl/8.0",
		CommandOutput: "login failed",
	}
	cases := []struct {
		q    string
		want bool
	}{
		{"203.0.113.7", true},
		{"wp-login", true},
		{"hunter2", true},
		{"CURL", true},
		{"ssh", false},
		{"does-not-exist", false},
	}
	for _, c := range cases {
		if got := eventMatches(e, c.q); got != c.want {
			t.Errorf("eventMatches(%q) = %v, want %v", c.q, got, c.want)
		}
	}
}

func TestHandleEventsSearchAndLimit(t *testing.T) {
	tr := tracer.GetInstance(func(event tracer.Event) {})
	tracer.BoundRecentEvents(1000)

	marker := "unique-marker-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	// High-value attack event (alert) and ordinary traffic (noise), both
	// carrying the same searchable marker.
	tr.TraceEvent(tracer.Event{SourceIp: "198.51.100.99", Protocol: "HTTP", Body: marker, Level: "alert"})
	tr.TraceEvent(tracer.Event{SourceIp: "198.51.100.98", Protocol: "HTTP", Body: marker + "-noise"})

	s, _ := New(parser.Dashboard{Address: ":9443"})

	var body struct {
		Count  int            `json:"count"`
		Events []tracer.Event `json:"events"`
	}

	// Default: only alert events surface, even when the search matches both.
	req := httptest.NewRequest(http.MethodGet, "/api/events?q="+url.QueryEscape(marker)+"&limit=100", nil)
	rr := httptest.NewRecorder()
	s.handleEvents(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Count != 1 {
		t.Fatalf("default count = %d, want 1 (alert only)", body.Count)
	}

	// all=1 surfaces the noise event too.
	reqAll := httptest.NewRequest(http.MethodGet, "/api/events?q="+url.QueryEscape(marker)+"&limit=100&all=1", nil)
	rrAll := httptest.NewRecorder()
	s.handleEvents(rrAll, reqAll)
	if err := json.Unmarshal(rrAll.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Count < 2 {
		t.Fatalf("all count = %d, want >= 2", body.Count)
	}

	// limit=1 clamps to exactly one.
	req2 := httptest.NewRequest(http.MethodGet, "/api/events?q="+url.QueryEscape(marker)+"&limit=1&all=1", nil)
	rr2 := httptest.NewRecorder()
	s.handleEvents(rr2, req2)
	if err := json.Unmarshal(rr2.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Count != 1 {
		t.Fatalf("limit count = %d, want 1", body.Count)
	}
}

func TestLoginFlow(t *testing.T) {
	s, _ := New(parser.Dashboard{Address: ":9443", Username: "admin", Password: "pw"})

	// GET login page.
	req := httptest.NewRequest(http.MethodGet, "/login", nil)
	rr := httptest.NewRecorder()
	s.handleLogin(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /login status = %d", rr.Code)
	}

	// POST wrong credentials -> 401.
	form := url.Values{"username": {"admin"}, "password": {"bad"}}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	s.handleLogin(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong creds status = %d, want 401", rr.Code)
	}

	// POST correct credentials -> 302 + session cookie.
	form = url.Values{"username": {"admin"}, "password": {"pw"}}
	req = httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr = httptest.NewRecorder()
	s.handleLogin(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("correct creds status = %d, want 302", rr.Code)
	}
	cookies := rr.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != sessionCookieName {
		t.Fatalf("expected session cookie, got %v", cookies)
	}
}

func TestHandleEventsCountryEnrichment(t *testing.T) {
	tr := tracer.GetInstance(func(event tracer.Event) {})
	tracer.BoundRecentEvents(1000)

	marker := "geo-marker-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	tr.TraceEvent(tracer.Event{SourceIp: "8.8.8.8", Protocol: "HTTP", RequestURI: "/" + marker, Level: "alert"})

	s, _ := New(parser.Dashboard{Address: ":9443"})
	req := httptest.NewRequest(http.MethodGet, "/api/events?q="+url.QueryEscape(marker)+"&limit=10", nil)
	rr := httptest.NewRecorder()
	s.handleEvents(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}

	var body struct {
		Events []struct {
			SourceIp    string `json:"SourceIp"`
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			Flag        string `json:"flag"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Events) == 0 {
		t.Fatalf("no events returned")
	}
	ev := body.Events[0]
	if ev.SourceIp != "8.8.8.8" {
		t.Errorf("SourceIp = %q, want 8.8.8.8", ev.SourceIp)
	}
	if ev.Country != "United States" || ev.CountryCode != "US" || ev.Flag != "🇺🇸" {
		t.Errorf("country enrichment = %q/%q/%q, want United States/US/🇺🇸", ev.Country, ev.CountryCode, ev.Flag)
	}
}

func TestBuildStats(t *testing.T) {
	events := []tracer.Event{
		{DateTime: "2026-12-01T10:00:00Z", SourceIp: "8.8.8.8"},
		{DateTime: "2026-12-01T11:00:00Z", SourceIp: "114.114.114.114"},
		{DateTime: "2026-12-02T10:00:00Z", SourceIp: "8.8.8.8"},
		{DateTime: "2026-12-02T11:00:00Z", SourceIp: "8.8.8.8"},
	}
	daily, countries := buildStats(events)

	if len(daily) != 2 {
		t.Fatalf("daily len = %d, want 2", len(daily))
	}
	if daily[0].Date != "2026-12-01" || daily[0].Count != 2 {
		t.Errorf("daily[0] = %+v, want 2026-12-01 count 2", daily[0])
	}
	if daily[1].Date != "2026-12-02" || daily[1].Count != 2 {
		t.Errorf("daily[1] = %+v, want 2026-12-02 count 2", daily[1])
	}

	if len(countries) != 2 {
		t.Fatalf("countries len = %d, want 2", len(countries))
	}
	if countries[0].Code != "US" || countries[0].Count != 3 || countries[0].Flag != "🇺🇸" {
		t.Errorf("countries[0] = %+v, want US count 3 flag 🇺🇸", countries[0])
	}
	if countries[1].Code != "CN" || countries[1].Count != 1 || countries[1].Flag != "🇨🇳" {
		t.Errorf("countries[1] = %+v, want CN count 1 flag 🇨🇳", countries[1])
	}
}

func TestDayKey(t *testing.T) {
	if got := dayKey("2026-12-04T22:31:00Z"); got != "2026-12-04" {
		t.Errorf("dayKey = %q, want 2026-12-04", got)
	}
	if got := dayKey("short"); got != "short" {
		t.Errorf("dayKey(short) = %q, want short", got)
	}
	if got := dayKey(""); got != "" {
		t.Errorf("dayKey(\"\") = %q, want empty", got)
	}
}

func TestRequireAuthRedirect(t *testing.T) {
	s, _ := New(parser.Dashboard{Address: ":9443", Username: "admin", Password: "pw"})

	// No cookie -> redirect to /login.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	s.requireAuth(s.handleIndex)(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("unauthenticated status = %d, want 302", rr.Code)
	}
	if loc := rr.Header().Get("Location"); loc != "/login" {
		t.Fatalf("redirect location = %q, want /login", loc)
	}
}

func TestServerStartAndServe(t *testing.T) {
	s, err := New(parser.Dashboard{
		Address:    "127.0.0.1:0",
		Username:   "admin",
		Password:   "pw",
		AllowedIPs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer s.Close()

	base := "http://" + s.Addr()
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Login as the allowed loopback IP.
	form := url.Values{"username": {"admin"}, "password": {"pw"}}
	resp, err := client.PostForm(base+"/login", form)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d, want 302", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) == 0 {
		t.Fatalf("no session cookie returned")
	}

	// Fetch events with the session cookie.
	req, _ := http.NewRequest(http.MethodGet, base+"/api/events", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("events status = %d, want 200", resp2.StatusCode)
	}
}

func TestHandleSessions(t *testing.T) {
	tr := tracer.GetInstance(func(event tracer.Event) {})

	agent := "198.51.100.150"
	quiet := "198.51.100.151"
	tr.TraceEvent(tracer.Event{Protocol: "HTTP", SourceIp: agent, RequestURI: "/llms.txt"})
	tr.TraceEvent(tracer.Event{Protocol: "MCP", SourceIp: agent, Msg: "New MCP initialize"})
	tr.TraceEvent(tracer.Event{Protocol: "HTTP", SourceIp: quiet, RequestURI: "/"})

	s, _ := New(parser.Dashboard{Address: ":9443", Username: "admin", Password: "pw"})

	type resp struct {
		Count    int                     `json:"count"`
		Sessions []tracer.SessionSummary `json:"sessions"`
	}
	get := func(target string) resp {
		rr := httptest.NewRecorder()
		s.handleSessions(rr, httptest.NewRequest(http.MethodGet, target, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("status = %d", rr.Code)
		}
		var r resp
		if err := json.Unmarshal(rr.Body.Bytes(), &r); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return r
	}
	find := func(r resp, ip string) *tracer.SessionSummary {
		for i := range r.Sessions {
			if r.Sessions[i].Source == ip {
				return &r.Sessions[i]
			}
		}
		return nil
	}

	// Default view lists only classified sources.
	r := get("/api/sessions")
	a := find(r, agent)
	if a == nil || a.Class != tracer.ClassAIAgent {
		t.Fatalf("agent session = %+v, want class %s", a, tracer.ClassAIAgent)
	}
	if find(r, quiet) != nil {
		t.Fatalf("unclassified source must be hidden by default")
	}

	// all=1 includes it; limit caps the list.
	if find(get("/api/sessions?all=1"), quiet) == nil {
		t.Fatalf("all=1 should include unclassified sources")
	}
	if got := get("/api/sessions?all=1&limit=1"); got.Count != 1 {
		t.Fatalf("limit count = %d, want 1", got.Count)
	}

	// The endpoint is behind authentication.
	rr := httptest.NewRecorder()
	s.requireAuth(s.handleSessions)(rr, httptest.NewRequest(http.MethodGet, "/api/sessions", nil))
	if rr.Code == http.StatusOK {
		t.Fatalf("unauthenticated request must not get the session list")
	}
}
