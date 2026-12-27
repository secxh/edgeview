package dashboard

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/siteprofile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSettingsRequiresAuthAndMutationHeader(t *testing.T) {
	t.Setenv("EDGEVIEW_STATE_DIR", t.TempDir())
	siteprofile.ResetCache()
	t.Cleanup(siteprofile.ResetCache)
	_, _, h := v2Server(t)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/settings", nil))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	c := loginCookie(t, h)
	req := httptest.NewRequest(http.MethodPut, "/api/v2/settings", bytes.NewBufferString(`{"site_name":"Northwind"}`))
	req.AddCookie(c)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestSettingsSaveAndLogo(t *testing.T) {
	t.Setenv("EDGEVIEW_STATE_DIR", t.TempDir())
	siteprofile.ResetCache()
	t.Cleanup(siteprofile.ResetCache)
	_, _, h := v2Server(t)
	c := loginCookie(t, h)

	body := map[string]any{
		"site_name": "Northwind Notes", "tagline": "Platform journal",
		"description":  "Notes from the platform group.",
		"about":        "Northwind Notes records how the platform team ships.",
		"footer":       "Written by the platform group.",
		"llm_provider": "ollama", "llm_model": "qwen2.5:7b",
		"llm_host":       "http://host.docker.internal:11434/api/chat",
		"tarpit_mode":    "aggressive",
		"tarpit_max_sec": 20,
		"tarpit_drip":    false,
	}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPut, "/api/v2/settings", bytes.NewReader(raw))
	req.AddCookie(c)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-EdgeView-Request", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), "Northwind Notes")
	assert.Contains(t, rec.Body.String(), "qwen2.5:7b")
	assert.Contains(t, rec.Body.String(), `"tarpit_mode":"aggressive"`)
	assert.Contains(t, rec.Body.String(), `"tarpit_max_sec":20`)
	assert.Contains(t, rec.Body.String(), `"tarpit_drip":false`)

	getReq := httptest.NewRequest(http.MethodGet, "/api/v2/settings", nil)
	getReq.AddCookie(c)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	require.Equal(t, http.StatusOK, getRec.Code)
	assert.Contains(t, getRec.Body.String(), `"tarpit_mode":"aggressive"`)
	assert.Contains(t, getRec.Body.String(), `"tarpit_max_sec":20`)
	assert.Contains(t, getRec.Body.String(), `"tarpit_drip":false`)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("logo", "logo.png")
	require.NoError(t, err)
	_, err = part.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 1, 2, 3})
	require.NoError(t, err)
	require.NoError(t, mw.Close())
	req = httptest.NewRequest(http.MethodPost, "/api/v2/settings/logo", &buf)
	req.AddCookie(c)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-EdgeView-Request", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), `"has_logo":true`)

	req = httptest.NewRequest(http.MethodGet, "/api/v2/settings/logo", nil)
	req.AddCookie(c)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "image/png", rec.Header().Get("Content-Type"))
}
