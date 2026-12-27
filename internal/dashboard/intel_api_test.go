package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/insight"
	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func intelTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	t.Setenv("EDGEVIEW_STATE_DIR", t.TempDir())
	t.Setenv("EDGEVIEW_DASHBOARD_API_TOKEN", "")

	srv, err := New(parser.Dashboard{
		Enabled:  true,
		Address:  ":0",
		Username: "admin",
		Password: "pw",
	})
	require.NoError(t, err)

	mem := insight.NewMemory(1000)
	now := time.Now().UTC()
	mem.AddEvent(tracer.Event{
		ID: "e1", DateTime: now.Add(-10 * time.Minute).Format(time.RFC3339),
		Protocol: "HTTP", SourceIp: "1.1.1.1", HTTPMethod: "POST", RequestURI: "/mcp",
		UserAgent: "Claude-MCP/1.0", Level: "alert",
		Metadata: map[string]string{
			"agent_class":   "ai_agent",
			"agent_score":   "80",
			"agent_signals": "mcp_connect,mcp_tools_list,ai_user_agent",
			"session_stage": "credential_access",
		},
	})
	mem.AddExchange(tracer.Exchange{EventID: "e1", Protocol: "HTTP", Source: "1.1.1.1", HeldMs: 3200})

	mem.AddEvent(tracer.Event{
		ID: "e2", DateTime: now.Add(-2 * time.Minute).Format(time.RFC3339),
		Protocol: "HTTP", SourceIp: "8.8.8.8", HTTPMethod: "GET", RequestURI: "/.env",
		UserAgent: "nuclei/3.0", Level: "alert",
		Metadata: map[string]string{
			"agent_class":   "scanner",
			"agent_score":   "15",
			"agent_signals": "scanner_ua",
			"session_stage": "recon",
		},
	})
	mem.AddExchange(tracer.Exchange{EventID: "e2", Protocol: "HTTP", Source: "8.8.8.8", HeldMs: 900})

	srv.SetRepository(mem, Meta{Version: "test"})
	mux := http.NewServeMux()
	mux.HandleFunc("/login", srv.handleLogin)
	srv.registerV2(mux)
	mux.HandleFunc("/api/v1/intel/ips", srv.handleIntelIPs)
	return srv, securityHeaders(mux)
}

func TestIntelIPsAuthAndFilters(t *testing.T) {
	_, h := intelTestServer(t)

	// 1. Unauthenticated request is rejected with standard Bearer challenge.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/intel/ips", nil))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "Bearer")

	// 2. Generate API token via admin settings endpoint.
	c := loginCookie(t, h)
	reqGen := httptest.NewRequest(http.MethodPost, "/api/v2/settings/api-token", nil)
	reqGen.AddCookie(c)
	reqGen.Header.Set(settingsHeader, "1")
	recGen := httptest.NewRecorder()
	h.ServeHTTP(recGen, reqGen)
	require.Equal(t, http.StatusOK, recGen.Code)
	var genBody map[string]any
	require.NoError(t, json.Unmarshal(recGen.Body.Bytes(), &genBody))
	tok, _ := genBody["token"].(string)
	require.True(t, len(tok) > 32 && tok[:4] == "evk_")

	// 3. Query string token must NOT be accepted.
	recQS := httptest.NewRecorder()
	h.ServeHTTP(recQS, httptest.NewRequest(http.MethodGet, "/api/v1/intel/ips?api_key="+tok, nil))
	assert.Equal(t, http.StatusUnauthorized, recQS.Code)

	// 4. Standard Authorization: Bearer <token> returns structured feed ordered newest-first.
	reqAuth := httptest.NewRequest(http.MethodGet, "/api/v1/intel/ips?since=1h", nil)
	reqAuth.Header.Set("Authorization", "Bearer "+tok)
	recAuth := httptest.NewRecorder()
	h.ServeHTTP(recAuth, reqAuth)
	require.Equal(t, http.StatusOK, recAuth.Code)

	var feed intelIPResponse
	require.NoError(t, json.Unmarshal(recAuth.Body.Bytes(), &feed))
	assert.Equal(t, "1.0", feed.SchemaVersion)
	require.Len(t, feed.Items, 2)
	assert.Equal(t, "8.8.8.8", feed.Items[0].IP)
	assert.Equal(t, "1.1.1.1", feed.Items[1].IP)
	assert.NotEmpty(t, feed.Items[1].Country)
	assert.NotEmpty(t, feed.Items[1].CountryCode)
	assert.Contains(t, feed.Items[1].Features, "mcp_connect")
	assert.Equal(t, int64(3200), feed.Items[1].HeldMs)
	assert.False(t, feed.NextSince.IsZero())

	// 5. X-API-Key header + class=ai + min_score filter.
	reqAI := httptest.NewRequest(http.MethodGet, "/api/v1/intel/ips?range=24h&class=ai&min_score=50", nil)
	reqAI.Header.Set("X-API-Key", tok)
	recAI := httptest.NewRecorder()
	h.ServeHTTP(recAI, reqAI)
	require.Equal(t, http.StatusOK, recAI.Code)
	var aiFeed intelIPResponse
	require.NoError(t, json.Unmarshal(recAI.Body.Bytes(), &aiFeed))
	require.Len(t, aiFeed.Items, 1)
	assert.Equal(t, "1.1.1.1", aiFeed.Items[0].IP)
	assert.Equal(t, "ai_agent", aiFeed.Items[0].Class)

	// 6. Token persists across server restart via dashboard-access.json.
	srv2, err := New(parser.Dashboard{Enabled: true, Address: ":0", Username: "admin", Password: "pw"})
	require.NoError(t, err)
	reqReload := httptest.NewRequest(http.MethodGet, "/api/v1/intel/ips", nil)
	reqReload.Header.Set("Authorization", "Bearer "+tok)
	assert.True(t, srv2.isAPITokenValid(reqReload))

	// 7. Revoke API token immediately invalidates Bearer requests.
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v2/settings/api-token", nil)
	reqDel.AddCookie(c)
	reqDel.Header.Set(settingsHeader, "1")
	recDel := httptest.NewRecorder()
	h.ServeHTTP(recDel, reqDel)
	require.Equal(t, http.StatusOK, recDel.Code)

	recAfter := httptest.NewRecorder()
	reqAfter := httptest.NewRequest(http.MethodGet, "/api/v1/intel/ips", nil)
	reqAfter.Header.Set("Authorization", "Bearer "+tok)
	h.ServeHTTP(recAfter, reqAfter)
	assert.Equal(t, http.StatusUnauthorized, recAfter.Code)
}

func TestIntelIPsEnvTokenAndBadParams(t *testing.T) {
	t.Setenv("EDGEVIEW_STATE_DIR", t.TempDir())
	t.Setenv("EDGEVIEW_DASHBOARD_API_TOKEN", "evk_env_static_token_for_test_123456")

	srv, err := New(parser.Dashboard{Enabled: true, Address: ":0", Username: "admin", Password: "pw"})
	require.NoError(t, err)
	srv.SetRepository(insight.NewMemory(100), Meta{Version: "test"})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/intel/ips?since=not-a-time", nil)
	req.Header.Set("Authorization", "Bearer evk_env_static_token_for_test_123456")
	rec := httptest.NewRecorder()
	srv.handleIntelIPs(rec, req)
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/intel/ips?since=5m", nil)
	reqOK.Header.Set("Authorization", "Bearer evk_env_static_token_for_test_123456")
	recOK := httptest.NewRecorder()
	srv.handleIntelIPs(recOK, reqOK)
	assert.Equal(t, http.StatusOK, recOK.Code)
}
