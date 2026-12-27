package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loginReq(s *Server, ip, user, pass string) *httptest.ResponseRecorder {
	form := url.Values{"username": {user}, "password": {pass}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = ip + ":5555"
	rec := httptest.NewRecorder()
	s.handleLogin(rec, req)
	return rec
}

func TestLoginThrottling(t *testing.T) {
	s, err := New(parser.Dashboard{Username: "admin", Password: "s3cret-pass"})
	require.NoError(t, err)

	for i := 0; i < loginMaxFailures; i++ {
		assert.Equal(t, http.StatusUnauthorized, loginReq(s, "203.0.113.5", "admin", "wrong").Code)
	}
	// Locked out: even the right password is refused for this source.
	assert.Equal(t, http.StatusTooManyRequests, loginReq(s, "203.0.113.5", "admin", "s3cret-pass").Code)
	// Another source is unaffected.
	assert.Equal(t, http.StatusFound, loginReq(s, "203.0.113.6", "admin", "s3cret-pass").Code)
}

func TestSecurityHeaders(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	assert.Contains(t, rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'")
	assert.Equal(t, "DENY", rec.Header().Get("X-Frame-Options"))
	assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
}

func TestHandleIPs_ListsHitSourcesNotLimitedByEventBuffer(t *testing.T) {
	tracer.GetInstance(func(tracer.Event) {}).TraceEvent(tracer.Event{
		Protocol: "HTTP", Level: "alert", SourceIp: "203.0.113.201", RemoteAddr: "203.0.113.201:1", RequestURI: "/.env",
	})
	tracer.GetInstance(nil).TraceEvent(tracer.Event{ // noise: not a hit
		Protocol: "HTTP", SourceIp: "203.0.113.202", RemoteAddr: "203.0.113.202:1", RequestURI: "/",
	})

	s, err := New(parser.Dashboard{Username: "a", Password: "b"})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	s.handleIPs(rec, httptest.NewRequest(http.MethodGet, "/api/ips", nil))
	require.Equal(t, 200, rec.Code)

	var body struct {
		Count int `json:"count"`
		IPs   []struct {
			IP   string `json:"ip"`
			Hits int    `json:"hits"`
		} `json:"ips"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	seen := map[string]bool{}
	for _, i := range body.IPs {
		seen[i.IP] = true
	}
	assert.True(t, seen["203.0.113.201"])
	assert.False(t, seen["203.0.113.202"])
	assert.Equal(t, len(body.IPs), body.Count)
}
