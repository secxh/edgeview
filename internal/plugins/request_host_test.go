package plugins

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRequestHost(t *testing.T) {
	cases := map[string]string{
		"blog.acme.io":       "blog.acme.io",
		"blog.acme.io:8443":  "blog.acme.io:8443",
		"10.1.2.3":           "10.1.2.3",
		"[2001:db8::1]:8080": "[2001:db8::1]:8080",
		"":                   "",
		`a"><script>`:        "",
		"bad host":           "",
		"-leading.example":   "",
	}
	for in, want := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = in
		assert.Equal(t, want, RequestHost(req), "host %q", in)
	}
}

func TestRequestHostnameAndScheme(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "blog.acme.io:8443"
	assert.Equal(t, "blog.acme.io", RequestHostname(req))
	assert.Equal(t, "http", RequestScheme(req))
	req.TLS = &tls.ConnectionState{}
	assert.Equal(t, "https", RequestScheme(req))
}

func TestSiteIndex_UsesRequestHostWhenNoServerName(t *testing.T) {
	req := httptest.NewRequest("GET", "/sitemap-1.xml", nil)
	req.Host = "shipit.test"
	req.TLS = &tls.ConnectionState{}

	m := &SiteIndex{}
	resp := m.HandleRequest(req)
	assert.Contains(t, resp.Body, "<loc>https://shipit.test/")
	assert.NotContains(t, resp.Body, "localhost")
	assert.Equal(t, "", m.ServerName, "shared instance must not be mutated")

	req = httptest.NewRequest("GET", "/robots.txt", nil)
	req.Host = "shipit.test"
	assert.Contains(t, (&SiteIndex{}).HandleRequest(req).Body, "Sitemap: http://shipit.test/sitemap.xml")
}

func TestSiteIndex_ExplicitServerNameWins(t *testing.T) {
	req := httptest.NewRequest("GET", "/robots.txt", nil)
	req.Host = "other.test"
	resp := (&SiteIndex{ServerName: "files.example.com"}).HandleRequest(req)
	assert.Contains(t, resp.Body, "Sitemap: http://files.example.com/sitemap.xml")
}

func TestSiteIndex_FooterPortFollowsScheme(t *testing.T) {
	req := httptest.NewRequest("GET", "/backup/", nil)
	req.Host = "shipit.test:8443"
	assert.Contains(t, (&SiteIndex{}).HandleRequest(req).Body, "Server at shipit.test Port 80")

	req.TLS = &tls.ConnectionState{}
	assert.Contains(t, (&SiteIndex{}).HandleRequest(req).Body, "Server at shipit.test Port 443")
}

func TestServicePortal_UsesRequestHostWhenNoServerName(t *testing.T) {
	req := httptest.NewRequest("GET", "/api-docs", nil)
	req.Host = "shipit.test"
	resp := (&ServicePortal{}).HandleRequest(req)
	assert.Contains(t, resp.Body, `"url": "http://shipit.test"`)
	assert.NotContains(t, resp.Body, "example.com")

	req = httptest.NewRequest("GET", "/static/app.js", nil)
	req.Host = "shipit.test"
	req.TLS = &tls.ConnectionState{}
	assert.Contains(t, (&ServicePortal{}).HandleRequest(req).Body, `return "https://shipit.test" + path;`)
}

func TestServicePortal_ExplicitServerNameWins(t *testing.T) {
	req := httptest.NewRequest("GET", "/api-docs", nil)
	req.Host = "other.test"
	resp := (&ServicePortal{ServerName: "internal.example.com"}).HandleRequest(req)
	assert.Contains(t, resp.Body, `"url": "http://internal.example.com"`)
}
