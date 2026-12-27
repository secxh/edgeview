package dashboard

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/insight"
	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func v2Server(t *testing.T) (*Server, *insight.Memory, http.Handler) {
	t.Helper()
	s, err := New(parser.Dashboard{Username: "admin", Password: "pw"})
	require.NoError(t, err)
	mem := insight.NewMemory(1000)
	s.SetRepository(mem, Meta{RetentionDays: 30})
	mux := http.NewServeMux()
	s.registerV2(mux)
	mux.Handle("/static/", staticHandler())
	mux.HandleFunc("/login", s.handleLogin)
	mux.HandleFunc("/", s.requireAuth(s.handleIndex))
	return s, mem, securityHeaders(mux)
}

func loginCookie(t *testing.T, h http.Handler) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("username=admin&password=pw"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.1:1000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusFound, rec.Code)
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func get(h http.Handler, path string, c *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.RemoteAddr = "203.0.113.1:1000"
	if c != nil {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestV2RequiresAuthAndReturnsJSON401(t *testing.T) {
	_, _, h := v2Server(t)
	for _, p := range []string{"/api/v2/meta", "/api/v2/overview", "/api/v2/sources", "/api/v2/events", "/api/v2/surfaces",
		"/api/v2/export/ips", "/api/v2/export/events.csv", "/api/v2/sources/1.2.3.4", "/api/v2/events/x"} {
		rec := get(h, p, nil)
		assert.Equal(t, http.StatusUnauthorized, rec.Code, p)
		assert.Contains(t, rec.Header().Get("Content-Type"), "application/json", p)
	}
}

func TestV2EndpointsServeRepositoryData(t *testing.T) {
	_, mem, h := v2Server(t)
	now := time.Now().UTC()
	mem.AddEvent(tracer.Event{ID: "a1", DateTime: now.Format(time.RFC3339), Protocol: "HTTP", SourceIp: "203.0.113.50",
		Level: "alert", HTTPMethod: "GET", RequestURI: "/.env", Description: "WordPress", AlertReason: "敏感路径: /.env",
		Metadata: map[string]string{"agent_class": "ai_agent", "agent_score": "88", "session_stage": "credential_access"}})
	mem.AddEvent(tracer.Event{ID: "a2", DateTime: now.Format(time.RFC3339), Protocol: "HTTP", SourceIp: "203.0.113.51",
		Level: "alert", HTTPMethod: "GET", RequestURI: "=cmd|' /C calc'!A0", Description: "=HYPERLINK(\"http://x\")",
		Metadata: map[string]string{"agent_class": "scanner", "session_stage": "recon"}})
	mem.AddExchange(tracer.Exchange{EventID: "a1", Source: "203.0.113.50", ReqBytes: 10, RespBytes: 4000, RespStatus: 200, HeldMs: 3000})
	c := loginCookie(t, h)

	var meta map[string]any
	rec := get(h, "/api/v2/meta", c)
	require.Equal(t, 200, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &meta))
	assert.Equal(t, "memory", meta["storage"])
	assert.Equal(t, true, meta["ready"])

	var ov insight.Overview
	rec = get(h, "/api/v2/overview?range=24h", c)
	require.Equal(t, 200, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ov))
	assert.Equal(t, 2, ov.Alerts)
	assert.Equal(t, int64(3), ov.Cost.HeldSeconds)
	assert.Equal(t, int64(3000), ov.Cost.HeldMs)

	var sp insight.SourcePage
	rec = get(h, "/api/v2/sources?class=ai_agent&sort=score", c)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &sp))
	require.Len(t, sp.Rows, 1)
	assert.Equal(t, "203.0.113.50", sp.Rows[0].IP)
	// an invalid class is ignored rather than reaching the repository
	rec = get(h, "/api/v2/sources?class=%27%3Bdrop", c)
	require.Equal(t, 200, rec.Code)

	var sd insight.SourceDetail
	rec = get(h, "/api/v2/sources/203.0.113.50", c)
	require.Equal(t, 200, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &sd))
	assert.Len(t, sd.Steps, 1)
	assert.Equal(t, http.StatusNotFound, get(h, "/api/v2/sources/9.9.9.9", c).Code)

	var ed insight.EventDetail
	rec = get(h, "/api/v2/events/a1", c)
	require.Equal(t, 200, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ed))
	require.NotNil(t, ed.Exchange)
	assert.Equal(t, http.StatusNotFound, get(h, "/api/v2/events/zzz", c).Code)

	rec = get(h, "/api/v2/surfaces", c)
	assert.Equal(t, 200, rec.Code)

	rec = get(h, "/api/v2/export/ips", c)
	assert.Equal(t, 200, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/plain")
	assert.ElementsMatch(t, []string{"203.0.113.50", "203.0.113.51"}, strings.Split(rec.Body.String(), ","))
	rec = get(h, "/api/v2/export/ips?class=ai_agent", c)
	assert.Equal(t, "203.0.113.50", rec.Body.String())
	rec = get(h, "/api/v2/export/ips?format=json", c)
	assert.Contains(t, rec.Body.String(), `"count":2`)

	// CSV export neutralises spreadsheet formulas coming from attackers.
	rec = get(h, "/api/v2/export/events.csv?level=alert", c)
	require.Equal(t, 200, rec.Code)
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/csv")
	body := rec.Body.String()
	assert.Contains(t, body, "'=cmd|")
	assert.Contains(t, body, `'=HYPERLINK`)
	assert.NotContains(t, body, ",=cmd|")
}

func TestV2MethodAndNoRepository(t *testing.T) {
	s, _, h := v2Server(t)
	c := loginCookie(t, h)
	req := httptest.NewRequest(http.MethodPost, "/api/v2/overview", nil)
	req.AddCookie(c)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)

	s.repo = nil
	assert.Equal(t, http.StatusServiceUnavailable, get(h, "/api/v2/overview", c).Code)
}

func TestV2DatabaseNotReadyIs503(t *testing.T) {
	s, _, h := v2Server(t)
	s.repo = notReadyRepo{insight.NewMemory(10)}
	c := loginCookie(t, h)
	rec := get(h, "/api/v2/overview", c)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Contains(t, rec.Body.String(), "database_not_ready")
	// internal errors never leak details
	s.repo = brokenRepo{insight.NewMemory(10)}
	rec = get(h, "/api/v2/overview?x=1", c)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.NotContains(t, rec.Body.String(), "secret-dsn")
}

func TestV2ConcurrencyCapReturns429(t *testing.T) {
	s, _, h := v2Server(t)
	c := loginCookie(t, h)
	for i := 0; i < maxConcurrent; i++ {
		s.v2.sem <- struct{}{}
	}
	rec := get(h, "/api/v2/surfaces", c)
	assert.Equal(t, http.StatusTooManyRequests, rec.Code)
	for i := 0; i < maxConcurrent; i++ {
		<-s.v2.sem
	}
	assert.Equal(t, 200, get(h, "/api/v2/surfaces", c).Code)
}

func TestV2ResultsAreBrieflyCached(t *testing.T) {
	s, _, h := v2Server(t)
	cr := &countingRepo{Repository: insight.NewMemory(10)}
	s.repo = cr
	c := loginCookie(t, h)
	get(h, "/api/v2/surfaces", c)
	get(h, "/api/v2/surfaces", c)
	assert.Equal(t, 1, cr.surfaces)
	get(h, "/api/v2/surfaces?range=7d", c)
	assert.Equal(t, 2, cr.surfaces)
}

func TestStaticAssetsAndStrictCSP(t *testing.T) {
	_, _, h := v2Server(t)
	for _, p := range []string{"/static/app.js", "/static/lib.js", "/static/i18n.js", "/static/globe.js", "/static/app.css", "/static/theme.js", "/static/favicon.svg", "/static/login.css"} {
		rec := get(h, p, nil)
		assert.Equal(t, 200, rec.Code, p)
		assert.NotEmpty(t, rec.Body.Bytes(), p)
		assert.Equal(t, "no-cache", rec.Header().Get("Cache-Control"), p)
		assert.NotEmpty(t, rec.Header().Get("ETag"), p)
		csp := rec.Header().Get("Content-Security-Policy")
		assert.Contains(t, csp, "script-src 'self'")
		assert.NotContains(t, csp, "unsafe-inline")
	}
	assert.Equal(t, 404, get(h, "/static/index.html", nil).Code, "html pages are not served as raw files")
	assert.Equal(t, 404, get(h, "/static/", nil).Code)

	rec := get(h, "/login", nil)
	assert.Equal(t, 200, rec.Code)
	assert.NotContains(t, rec.Body.String(), "<script>")
	assert.NotContains(t, rec.Body.String(), "style=")
	// index requires login
	assert.Equal(t, http.StatusFound, get(h, "/", nil).Code)
	c := loginCookie(t, h)
	rec = get(h, "/", c)
	assert.Equal(t, 200, rec.Code)
	assert.Contains(t, rec.Body.String(), "/static/app.js")
}

func TestUIDoesNotUseUnsafeSinks(t *testing.T) {
	for _, name := range []string{"app.js", "lib.js", "i18n.js", "globe.js"} {
		b, err := fs.ReadFile(staticFS, name)
		require.NoError(t, err)
		src := string(b)
		for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
			assert.NotContains(t, src, bad, "%s must not use %s: event data is attacker-controlled", name, bad)
		}
	}
}

func TestRenderLoginError(t *testing.T) {
	assert.NotContains(t, renderLogin(""), `role="alert"`)
	assert.Contains(t, renderLogin("bad"), `role="alert"`)
}

func TestGzipMiddleware(t *testing.T) {
	h := gzipMiddleware(staticHandler())
	req := httptest.NewRequest(http.MethodGet, "/static/globe.js", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "gzip", rec.Header().Get("Content-Encoding"))
	etag := rec.Header().Get("ETag")
	require.NotEmpty(t, etag)

	zr, err := gzip.NewReader(rec.Body)
	require.NoError(t, err)
	defer zr.Close()
	raw, err := io.ReadAll(zr)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "ThreatGlobe")
	assert.Less(t, rec.Body.Len(), len(raw), "gzipped payload must be smaller than raw JS")

	// 304 Not Modified must bypass gzip cleanly
	req304 := httptest.NewRequest(http.MethodGet, "/static/globe.js", nil)
	req304.Header.Set("Accept-Encoding", "gzip")
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	assert.Equal(t, http.StatusNotModified, rec304.Code)
	assert.Empty(t, rec304.Header().Get("Content-Encoding"))
}

type countingRepo struct {
	insight.Repository
	surfaces int
}

func (c *countingRepo) Surfaces(ctx context.Context, r insight.Range) ([]insight.SurfaceRow, error) {
	c.surfaces++
	return c.Repository.Surfaces(ctx, r)
}

type notReadyRepo struct{ insight.Repository }

func (notReadyRepo) Overview(context.Context, insight.Range) (insight.Overview, error) {
	return insight.Overview{}, insight.ErrNotReady
}

type brokenRepo struct{ insight.Repository }

func (brokenRepo) Overview(context.Context, insight.Range) (insight.Overview, error) {
	return insight.Overview{}, fmt.Errorf("pq: password authentication failed (secret-dsn)")
}
