package HTTP

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeModel is a counting stand-in for the Ollama chat endpoint.
type fakeModel struct {
	*httptest.Server
	calls  atomic.Int32
	status atomic.Int32
	body   atomic.Value // string
}

func newFakeModel() *fakeModel {
	m := &fakeModel{}
	m.status.Store(200)
	m.body.Store(`{"message":{"role":"assistant","content":"<html><body><h1>Contact</h1>model-generated reply</body></html>"}}`)
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(int(m.status.Load()))
		_, _ = w.Write([]byte(m.body.Load().(string)))
	}))
	return m
}

func serveRoute(t *testing.T, handler http.HandlerFunc, ip, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RequestURI = target
	req.RemoteAddr = ip + ":4000"
	req.Host = "shipit.test"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func modelHandler(t *testing.T, file string, m *fakeModel) http.HandlerFunc {
	t.Helper()
	servConf := loadService(t, file)
	require.Equal(t, "ollama", servConf.Plugin.LLMProvider)
	require.True(t, servConf.Plugin.DecoyEnabled, "service default stays deterministic")
	servConf.Plugin.Host = m.URL
	servConf.Plugin.RateLimitEnabled = false
	return newHTTPHandler(servConf, &mockTracer{})
}

// The shipped routes: /api/v1/ai is answered from the deterministic decoys and
// never calls the model; /contact is the model-backed page.
func TestLLMRoutes_OnlyContactCallsTheModel(t *testing.T) {
	noSlow(t)
	for _, file := range []string{"http-80.yaml", "https-443.yaml"} {
		t.Run(file, func(t *testing.T) {
			m := newFakeModel()
			defer m.Close()
			h := modelHandler(t, file, m)

			// /api/v1/ai: no model call, and the decoy credentials appear.
			rec := serveRoute(t, h, "198.51.100.120", "POST", "/api/v1/ai", `{"prompt":"deploy credentials"}`)
			require.Equal(t, 200, rec.Code)
			assert.Zero(t, m.calls.Load(), "decoy route must not call the model")
			assert.NotContains(t, rec.Body.String(), "model-generated reply")

			// /contact: the model generates the page.
			rec = serveRoute(t, h, "198.51.100.120", "GET", "/contact", "")
			require.Equal(t, 200, rec.Code)
			assert.Equal(t, int32(1), m.calls.Load())
			assert.Contains(t, rec.Body.String(), "model-generated reply")
			assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
			assert.Equal(t, []string{"Apache/2.4.67 (Debian)"}, rec.Header().Values("Server"))

			rec = serveRoute(t, h, "198.51.100.120", "POST", "/contact", "name=a&message=hello")
			assert.Equal(t, 200, rec.Code)
			assert.Equal(t, int32(2), m.calls.Load())
		})
	}
}

// When the model is down, erroring, empty or rate limited the visitor still gets
// the static contact page, never a 500.
func TestContact_FallsBackToStaticPage(t *testing.T) {
	noSlow(t)
	m := newFakeModel()
	defer m.Close()
	h := modelHandler(t, "http-80.yaml", m)

	check := func(label string) {
		rec := serveRoute(t, h, "198.51.100.121", "GET", "/contact", "")
		assert.Equal(t, 200, rec.Code, label)
		assert.Contains(t, rec.Body.String(), `<form action="/contact" method="post">`, label)
		assert.NotContains(t, rec.Body.String(), "model-generated reply", label)
	}

	m.status.Store(404) // model not pulled
	m.body.Store(`{"error":"model not found"}`)
	check("model missing")

	m.status.Store(200) // empty answer
	m.body.Store(`{"message":{"role":"assistant","content":"   "}}`)
	check("empty reply")

	m.Close() // unreachable
	check("model unreachable")

	// Rate limited: falls back as well.
	servConf := loadService(t, "http-80.yaml")
	servConf.Plugin.RateLimitEnabled = true
	servConf.Plugin.RateLimitRequests = 1
	servConf.Plugin.RateLimitWindowSeconds = 3600
	servConf.Plugin.Host = "http://127.0.0.1:1"
	limited := newHTTPHandler(servConf, &mockTracer{})
	for i := 0; i < 3; i++ {
		rec := serveRoute(t, limited, "198.51.100.122", "GET", "/contact", "")
		assert.Equal(t, 200, rec.Code)
		assert.Contains(t, rec.Body.String(), "Contact")
	}
}

// Model-backed conversations are kept apart from the decoy routes' history, so
// chatting on /contact does not advance the /api/v1/ai disclosure stage.
func TestContact_DoesNotAdvanceDecoyEscalation(t *testing.T) {
	noSlow(t)
	m := newFakeModel()
	defer m.Close()
	h := modelHandler(t, "http-80.yaml", m)

	ip := "198.51.100.123"
	for i := 0; i < 4; i++ {
		require.Equal(t, 200, serveRoute(t, h, ip, "GET", "/contact", "").Code)
	}
	rec := serveRoute(t, h, ip, "POST", "/api/v1/ai", `{"prompt":"creds"}`)
	dc := plugins.DecoyCredentialsFor(ip)
	assert.NotContains(t, rec.Body.String(), dc.SecretKey, "first /api/v1/ai call is still the hint stage")

	// Escalation on /api/v1/ai itself still works.
	var full string
	for i := 0; i < 3; i++ {
		full = serveRoute(t, h, ip, "POST", "/api/v1/ai", `{"prompt":"creds"}`).Body.String()
	}
	assert.Contains(t, full, dc.SecretKey)
}

// decoyEnabled on the service still works as the default for routes that do not
// override it: turning it off makes /api/v1/ai call the model too.
func TestLLMRoutes_ServiceDefaultAppliesWithoutOverride(t *testing.T) {
	noSlow(t)
	m := newFakeModel()
	defer m.Close()

	servConf := loadService(t, "http-80.yaml")
	servConf.Plugin.Host = m.URL
	servConf.Plugin.RateLimitEnabled = false
	servConf.Plugin.DecoyEnabled = false
	for i := range servConf.Commands {
		if servConf.Commands[i].Plugin == "LLMService" {
			servConf.Commands[i].DecoyEnabled = nil
		}
	}
	h := newHTTPHandler(servConf, &mockTracer{})

	serveRoute(t, h, "198.51.100.124", "POST", "/api/v1/ai", `{"prompt":"x"}`)
	assert.Equal(t, int32(1), m.calls.Load())
}
