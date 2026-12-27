package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/stretchr/testify/require"
)

func TestPasswordAndAllowlistPersist(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("EDGEVIEW_STATE_DIR", dir)
	s, err := New(parser.Dashboard{Username: "admin", Password: "original-pass", AllowedIPs: []string{"127.0.0.1/32", "192.0.2.10"}})
	require.NoError(t, err)

	if err := s.changePassword("wrong", "new-password", "new-password"); err == nil {
		t.Fatal("wrong current password should fail")
	}
	if err := s.changePassword("original-pass", "new-password", "new-password"); err != nil {
		t.Fatal(err)
	}
	if s.credentialsMatch("admin", "original-pass") || !s.credentialsMatch("admin", "new-password") {
		t.Fatal("password change did not take effect")
	}

	if err := s.changeAllowlist([]string{"192.0.2.10"}, "127.0.0.1"); err == nil {
		t.Fatal("allowlist must keep the current client IP")
	}
	if err := s.changeAllowlist([]string{"127.0.0.1", "192.0.2.10", "192.0.2.10"}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	again, err := New(parser.Dashboard{Username: "admin", Password: "original-pass", AllowedIPs: []string{"10.0.0.0/8"}})
	require.NoError(t, err)
	if !again.credentialsMatch("admin", "new-password") {
		t.Fatal("saved password was not reloaded")
	}
	if !again.ipAllowed("192.0.2.10") || again.ipAllowed("10.1.2.3") {
		t.Fatal("saved allowlist was not reloaded")
	}
}

func TestSettingsPasswordEndpoint(t *testing.T) {
	t.Setenv("EDGEVIEW_STATE_DIR", t.TempDir())
	_, _, h := v2Server(t)
	c := loginCookie(t, h)
	req := httptest.NewRequest(http.MethodPut, "/api/v2/settings/password", bytes.NewBufferString(`{"current":"pw","next":"another-pass","confirm":"another-pass"}`))
	req.AddCookie(c)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-EdgeView-Request", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)

	var payload map[string]any
	get := httptest.NewRequest(http.MethodGet, "/api/v2/settings", nil)
	get.AddCookie(c)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, get)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &payload))
	if payload["password_changed"] != true {
		t.Fatalf("settings = %v", payload)
	}
}
