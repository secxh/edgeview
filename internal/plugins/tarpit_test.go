package plugins

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSiteIndex_RobotsTxt(t *testing.T) {
	maze := &SiteIndex{ServerName: "files.example.com"}

	resp := maze.HandleRequest(newRequest("/robots.txt"))

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.ContentType, "text/plain")
	assert.Contains(t, resp.Body, "User-agent: *")
	assert.Contains(t, resp.Body, "Disallow: /")
	assert.Contains(t, resp.Body, "Sitemap: http://files.example.com/sitemap.xml")
}

func TestSiteIndex_RobotsTxt_Deterministic(t *testing.T) {
	maze := &SiteIndex{}

	a := maze.HandleRequest(newRequest("/robots.txt"))
	b := maze.HandleRequest(newRequest("/robots.txt"))

	assert.Equal(t, a.Body, b.Body)
}

func TestSiteIndex_SitemapIndex(t *testing.T) {
	maze := &SiteIndex{ServerName: "files.example.com"}

	resp := maze.HandleRequest(newRequest("/sitemap.xml"))

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.ContentType, "xml")
	assert.Contains(t, resp.Body, "<sitemapindex")
	assert.Contains(t, resp.Body, "<loc>http://files.example.com/sitemap-1.xml</loc>")
}

func TestSiteIndex_SitemapURLSet(t *testing.T) {
	maze := &SiteIndex{ServerName: "files.example.com"}

	resp := maze.HandleRequest(newRequest("/sitemap-1.xml"))

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.ContentType, "xml")
	assert.Contains(t, resp.Body, "<urlset")
	assert.Contains(t, resp.Body, "<loc>http://files.example.com/")
}

func TestSiteIndex_Sitemap_Deterministic(t *testing.T) {
	maze := &SiteIndex{}

	a := maze.HandleRequest(newRequest("/sitemap-2.xml"))
	b := maze.HandleRequest(newRequest("/sitemap-2.xml"))

	assert.Equal(t, a.Body, b.Body)
}

func TestSiteIndex_SitemapURLsResolveToMaze(t *testing.T) {
	maze := &SiteIndex{}

	sitemap := maze.HandleRequest(newRequest("/sitemap-3.xml"))
	assert.Equal(t, http.StatusOK, sitemap.StatusCode)

	resolved := 0
	for _, line := range strings.Split(sitemap.Body, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "<url><loc>") {
			continue
		}
		raw := strings.TrimPrefix(line, "<url><loc>")
		raw = strings.TrimSuffix(raw, "</loc></url>")
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		resolved++
		// Every advertised URL must lead back into the maze (HTTP 200).
		assert.Equal(t, http.StatusOK, maze.HandleRequest(newRequest(u.Path)).StatusCode, "unresolvable URL: %s", raw)
	}
	// A numbered sitemap should advertise a non-trivial number of URLs.
	assert.GreaterOrEqual(t, resolved, 20)
}
