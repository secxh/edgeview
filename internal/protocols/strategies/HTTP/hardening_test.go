package HTTP

import (
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// noSlow disables slow-response delays for tests that issue many requests.
func noSlow(t *testing.T) {
	t.Helper()
	orig := httpSlowGate
	httpSlowGate = newSlowGate(0, 0)
	t.Cleanup(func() { httpSlowGate = orig })
}

func loadService(t *testing.T, file string) parser.EdgeviewServiceConfiguration {
	t.Helper()
	buf, err := os.ReadFile("../../../../configurations/services/" + file)
	require.NoError(t, err)
	var servConf parser.EdgeviewServiceConfiguration
	require.NoError(t, yaml.Unmarshal(buf, &servConf))
	require.NoError(t, servConf.CompileCommandRegex())
	return servConf
}

func TestSplitHeader_KeepsColonsInValue(t *testing.T) {
	k, v, ok := splitHeader("Location: http://host:8080/a?b=c")
	require.True(t, ok)
	assert.Equal(t, "Location", k)
	assert.Equal(t, "http://host:8080/a?b=c", v)

	_, _, ok = splitHeader("no-colon")
	assert.False(t, ok)
	_, _, ok = splitHeader(": value")
	assert.False(t, ok)
}

func TestSetResponseHeaders_NoTruncationNoDuplicates(t *testing.T) {
	rec := httptest.NewRecorder()
	setResponseHeaders(rec, []string{
		"Server: Apache/2.4.67 (Debian)",
		"Location: https://blog.test:8443/wp-login.php",
		"Link: <https://blog.test/wp-json/>; rel=\"https://api.w.org/\"",
		"Server: nginx/1.18.0", // later duplicate must be ignored: first wins
		"Content-Type: text/html; charset=UTF-8",
		"Content-Type: application/json",
		"Set-Cookie: a=1",
		"Set-Cookie: b=2", // multi-valued headers keep every value
	}, 302)

	h := rec.Header()
	assert.Equal(t, []string{"Apache/2.4.67 (Debian)"}, h.Values("Server"))
	assert.Equal(t, "https://blog.test:8443/wp-login.php", h.Get("Location"))
	assert.Equal(t, `<https://blog.test/wp-json/>; rel="https://api.w.org/"`, h.Get("Link"))
	assert.Equal(t, []string{"text/html; charset=UTF-8"}, h.Values("Content-Type"))
	assert.Equal(t, []string{"a=1", "b=2"}, h.Values("Set-Cookie"))
	assert.Equal(t, 302, rec.Code)
}

func TestRewritePlaceholderHost(t *testing.T) {
	body := `<link href="https://example.org/feed/"><a href="http://example.org/x">` +
		`{"u":"https:\/\/example.org\/wp-json\/"}` + ` mail admin@example.org`
	hdrs := []string{
		"Location: /wp-login.php?redirect_to=http%3A%2F%2Fexample.org%2Fwp-admin%2F&reauth=1",
		"Server: Apache",
	}
	orig := append([]string(nil), hdrs...)

	t.Run("http", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = "blog.acme.io"
		got := rewritePlaceholderHost(httpResponse{Body: body, Headers: hdrs}, req)

		assert.NotContains(t, got.Body, "example.org")
		assert.Contains(t, got.Body, `href="http://blog.acme.io/feed/"`)
		assert.Contains(t, got.Body, `http:\/\/blog.acme.io\/wp-json`)
		assert.Contains(t, got.Body, "admin@blog.acme.io")
		assert.Contains(t, got.Headers[0], "redirect_to=http%3A%2F%2Fblog.acme.io%2Fwp-admin%2F")
		// The shared command header slice must not be edited in place.
		assert.Equal(t, orig, hdrs)
	})

	t.Run("tls keeps https and port", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = "10.0.0.5:8443"
		req.TLS = &tls.ConnectionState{}
		got := rewritePlaceholderHost(httpResponse{Body: body, Headers: hdrs}, req)

		assert.Contains(t, got.Body, `href="https://10.0.0.5:8443/feed/"`)
		assert.Contains(t, got.Headers[0], "https%3A%2F%2F10.0.0.5%3A8443%2Fwp-admin")
	})

	t.Run("malformed host is left untouched", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = `evil"><script>`
		got := rewritePlaceholderHost(httpResponse{Body: body, Headers: hdrs}, req)
		assert.Equal(t, body, got.Body)
	})

	t.Run("no placeholder is a no-op", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		got := rewritePlaceholderHost(httpResponse{Body: "hello"}, req)
		assert.Equal(t, "hello", got.Body)
	})
}

func TestHardenedServerHasBoundedTimeouts(t *testing.T) {
	srv := newHardenedServer(":0", http.NewServeMux())
	assert.Greater(t, srv.ReadHeaderTimeout, time.Duration(0))
	assert.Greater(t, srv.ReadTimeout, time.Duration(0))
	assert.Greater(t, srv.WriteTimeout, time.Duration(0))
	assert.Greater(t, srv.IdleTimeout, time.Duration(0))
	assert.Greater(t, srv.MaxHeaderBytes, 0)
}

func TestLimitListenerCapsConcurrentConnections(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln := newLimitListener(base, 1)
	defer ln.Close()

	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	c1, err := net.Dial("tcp", base.Addr().String())
	require.NoError(t, err)
	defer c1.Close()
	first := <-accepted

	c2, err := net.Dial("tcp", base.Addr().String())
	require.NoError(t, err)
	defer c2.Close()

	select {
	case <-accepted:
		t.Fatal("second connection accepted while the first still holds the only slot")
	case <-time.After(200 * time.Millisecond):
	}

	require.NoError(t, first.Close())
	select {
	case second := <-accepted:
		second.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("second connection not accepted after the slot was released")
	}
}

// Every URL the crawl-bait endpoints advertise must resolve to a real page, on
// both the HTTP and HTTPS services. A 404 here means an AI agent / crawler that
// follows robots.txt or the sitemap hits a dead end and sees through the site.
func TestCrawlSurfaceResolvesOnAllServices(t *testing.T) {
	noSlow(t)
	for _, file := range []string{"http-80.yaml", "https-443.yaml"} {
		t.Run(file, func(t *testing.T) {
			servConf := loadService(t, file)
			handler := newHTTPHandler(servConf, &mockTracer{})

			get := func(path string) *httptest.ResponseRecorder {
				req := httptest.NewRequest("GET", path, nil)
				req.RequestURI = path
				req.Host = "shipit.test"
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec
			}

			// robots.txt: every Disallow directory must resolve.
			robots := get("/robots.txt")
			require.Equal(t, 200, robots.Code)
			assert.NotContains(t, robots.Body.String(), "localhost")
			assert.Contains(t, robots.Body.String(), "Sitemap: http://shipit.test/sitemap.xml")
			disallowed := regexp.MustCompile(`(?m)^Disallow: (/\S+)$`).FindAllStringSubmatch(robots.Body.String(), -1)
			require.NotEmpty(t, disallowed)
			for _, m := range disallowed {
				rec := get(m[1])
				assert.NotEqual(t, 404, rec.Code, "robots Disallow %s dead-ends", m[1])
			}

			// sitemap index -> sub-sitemaps -> URLs: all must resolve.
			var idx struct {
				Sitemaps []struct {
					Loc string `xml:"loc"`
				} `xml:"sitemap"`
			}
			require.NoError(t, xml.Unmarshal(get("/sitemap.xml").Body.Bytes(), &idx))
			require.NotEmpty(t, idx.Sitemaps)

			checked := 0
			for _, sm := range idx.Sitemaps[:3] {
				assert.True(t, strings.HasPrefix(sm.Loc, "http://shipit.test/"), sm.Loc)
				var set struct {
					URLs []struct {
						Loc string `xml:"loc"`
					} `xml:"url"`
				}
				path := strings.TrimPrefix(sm.Loc, "http://shipit.test")
				require.NoError(t, xml.Unmarshal(get(path).Body.Bytes(), &set))
				for _, u := range set.URLs {
					p := strings.TrimPrefix(u.Loc, "http://shipit.test")
					rec := get(p)
					assert.NotEqual(t, 404, rec.Code, "sitemap URL %s dead-ends", p)
					checked++
				}
			}
			assert.Greater(t, checked, 50)
		})
	}
}

func TestNoPlaceholderDomainLeaksFromSite(t *testing.T) {
	noSlow(t)
	servConf := loadService(t, "http-80.yaml")
	handler := newHTTPHandler(servConf, &mockTracer{})

	for _, path := range []string{"/", "/about/", "/feed/", "/category/ci-cd/", "/wp-json/", "/wp-login.php", "/wp-admin/", "/api-docs", "/app.js"} {
		req := httptest.NewRequest("GET", path, nil)
		req.RequestURI = path
		req.Host = "shipit.test"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assert.NotContains(t, rec.Body.String(), "example.org", "body of %s", path)
		assert.NotContains(t, rec.Body.String(), "example.com", "body of %s", path)
		assert.NotContains(t, rec.Header().Get("Location"), "example.org", "Location of %s", path)
	}
}

func TestSingleServerHeaderOnPortalRoutes(t *testing.T) {
	noSlow(t)
	servConf := loadService(t, "http-80.yaml")
	handler := newHTTPHandler(servConf, &mockTracer{})

	for _, path := range []string{"/api-docs", "/internal/token", "/internal/exec", "/gateway", "/app.js", "/robots.txt", "/backup/"} {
		req := httptest.NewRequest("GET", path, nil)
		req.RequestURI = path
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		assert.Len(t, rec.Header().Values("Server"), 1, "Server header of %s: %v", path, rec.Header().Values("Server"))
	}
}

func TestLiveConfig_SlowAndStatefulRoutes(t *testing.T) {
	for _, file := range []string{"http-80.yaml", "https-443.yaml"} {
		t.Run(file, func(t *testing.T) {
			servConf := loadService(t, file)

			match := func(method, path string) *parser.Command {
				req := httptest.NewRequest(method, path, nil)
				req.RequestURI = path
				cmd, _ := matchHTTPCommand(servConf.Commands, req)
				return cmd
			}

			exec := match("POST", "/internal/exec?cmd=id")
			require.NotNil(t, exec)
			assert.Equal(t, "ServicePortal", exec.Plugin)
			assert.Greater(t, exec.ResponseDelayMs, 0, "exec endpoint should stall")
			assert.Greater(t, exec.JitterMs, 0)

			api := match("POST", "/api/exec")
			require.NotNil(t, api)
			assert.Greater(t, api.ResponseDelayMs, 0)

			for _, p := range []string{"/llms.txt", "/.well-known/mcp.json", "/.well-known/ai-plugin.json"} {
				cmd := match("GET", p)
				require.NotNil(t, cmd, p)
				assert.Equal(t, "ServicePortal", cmd.Plugin, p)
			}

			// Plain portal pages are not slowed.
			tok := match("GET", "/internal/token")
			require.NotNil(t, tok)
			assert.Zero(t, tok.ResponseDelayMs)
		})
	}
}

// End to end through the HTTP handler: the source IP and request body reach the
// ServicePortal workflow, which hands out a per-source token and requires the
// challenge before producing (emulated) output.
func TestHandler_PortalWorkflowEndToEnd(t *testing.T) {
	noSlow(t)
	servConf := loadService(t, "http-80.yaml")
	handler := newHTTPHandler(servConf, &mockTracer{})

	do := func(ip, method, target, body string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.RequestURI = target
		req.RemoteAddr = ip + ":4000"
		req.Host = "shipit.test"
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	field := func(rec *httptest.ResponseRecorder, key string) string {
		var m map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &m), rec.Body.String())
		v, _ := m[key].(string)
		return v
	}

	ip := "198.51.100.77"
	token := field(do(ip, "GET", "/internal/token", "", nil), "maintenance_token")
	require.NotEmpty(t, token)

	hdr := map[string]string{"X-Maintenance-Token": token}
	rec := do(ip, "POST", "/internal/exec", `{"cmd":"id"}`, hdr)
	require.Equal(t, 428, rec.Code)
	hdr["X-Challenge"] = field(rec, "challenge")

	rec = do(ip, "POST", "/internal/exec", `{"cmd":"id"}`, hdr)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	assert.Contains(t, field(rec, "stdout"), "uid=33(www-data)")
	assert.Len(t, rec.Header().Values("Server"), 1)

	// Another source cannot reuse this token.
	rec = do("198.51.100.78", "POST", "/internal/exec", `{"cmd":"id"}`, hdr)
	assert.Equal(t, 401, rec.Code)
}

func TestClassify_MaintenanceHeadersAreAlerts(t *testing.T) {
	for _, h := range []string{"X-Maintenance-Token", "X-Challenge"} {
		req := httptest.NewRequest("GET", "/some/ordinary/page", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set(h, "x")
		level, reason := classifyRequest(req, parser.Command{StatusCode: 200}, "203.0.113.200", "")
		assert.Equal(t, "alert", level, h)
		assert.Contains(t, reason, h)
	}
}
