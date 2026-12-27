package HTTP

import (
	"net/http/httptest"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/plugins"
	"github.com/stretchr/testify/assert"
)

// TestHTTPHandler_TarpitEndpoints exercises the full HTTP dispatch path (command
// matching -> plugin dispatch -> response) for the generalized tarpit, ensuring
// the robots.txt and sitemap bait endpoints are actually served.
func TestHTTPHandler_TarpitEndpoints(t *testing.T) {
	servConf := parser.EdgeviewServiceConfiguration{
		ServerName:    "www.smoke.test",
		ServerVersion: "Apache/2.4.41 (Ubuntu)",
		Commands: []parser.Command{
			{RegexStr: "^(.+)$", Plugin: plugins.SiteIndexPluginName, StatusCode: 200},
		},
	}
	if err := servConf.CompileCommandRegex(); err != nil {
		t.Fatal(err)
	}

	handler := newHTTPHandler(servConf, &mockTracer{})

	tests := []struct {
		path        string
		bodySubstr  string
		contentType string
	}{
		{"/robots.txt", "User-agent: *", "text/plain"},
		{"/sitemap.xml", "<sitemapindex", "xml"},
		{"/sitemap-1.xml", "<urlset", "xml"},
	}

	for _, tt := range tests {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "http://localhost"+tt.path, nil)
		handler.ServeHTTP(rec, req)

		assert.Equal(t, 200, rec.Code, "path %s", tt.path)
		assert.Contains(t, rec.Body.String(), tt.bodySubstr, "path %s", tt.path)
		assert.Contains(t, rec.Header().Get("Content-Type"), tt.contentType, "path %s", tt.path)
	}
}
