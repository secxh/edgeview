package plugins

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/edgeview/edgeview/v3/pkg/plugin"
	"github.com/stretchr/testify/assert"
)

func TestBlogArchiveRegistered(t *testing.T) {
	p, ok := plugin.GetHTTP(BlogArchivePluginName)
	assert.True(t, ok, "BlogArchive must be registered as an HTTP plugin")
	assert.NotNil(t, p)
}

func blogBody(path string) (int, string) {
	b := &BlogArchive{}
	resp := b.HandleRequest(httptest.NewRequest("GET", path, nil))
	return resp.StatusCode, resp.Body
}

func TestBlogArchivePluginName(t *testing.T) {
	assert.Equal(t, "BlogArchive", BlogArchivePluginName)
}

func TestBlogArchiveCategoryWithPosts(t *testing.T) {
	code, body := blogBody("/category/ci-cd/")
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "CI/CD")
	assert.Contains(t, body, "Automating Docker image builds")
	assert.Contains(t, body, "GitLab CI pipeline")
	assert.Contains(t, body, "Blue-green deployments")
}

func TestBlogArchiveEmptyCategorySynthesised(t *testing.T) {
	code, body := blogBody("/category/monitoring/")
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "Monitoring")
	assert.NotContains(t, body, "Page not found")
	assert.Contains(t, body, "article")
}

func TestBlogArchiveTag(t *testing.T) {
	code, body := blogBody("/tag/github-actions/")
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "github-actions")
	assert.Contains(t, body, "Automating Docker image builds")
}

func TestBlogArchiveAuthor(t *testing.T) {
	code, body := blogBody("/author/jordanlee/")
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "Jordan Lee")
}

func TestBlogArchiveSinglePost(t *testing.T) {
	code, body := blogBody("/automating-docker-image-builds-github-actions/")
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "Automating Docker image builds with GitHub Actions")
	assert.Contains(t, body, "entry-content")
	assert.Contains(t, body, "Multi-stage builds")
}

func TestBlogArchiveUnknownSlugSynthesised(t *testing.T) {
	code, body := blogBody("/some-random-post/")
	assert.Equal(t, 200, code)
	assert.NotContains(t, body, "Page not found")
	assert.Contains(t, body, "entry-content")
}

func TestBlogArchivePagination(t *testing.T) {
	code, body := blogBody("/page/2/")
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "Page 2")
}

func TestBlogArchiveAbout(t *testing.T) {
	code, body := blogBody("/about/")
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "About")
}

func TestBlogArchiveMonthlyArchive(t *testing.T) {
	code, body := blogBody("/2026/06/")
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "June 2026")
	assert.Contains(t, body, "Automating Docker image builds")
}

func TestBlogArchivePrivacyPolicy(t *testing.T) {
	code, body := blogBody("/privacy-policy/")
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "Privacy Policy")
}

func TestBlogArchiveFeed(t *testing.T) {
	b := &BlogArchive{}
	resp := b.HandleRequest(httptest.NewRequest("GET", "/feed/", nil))
	assert.Equal(t, 200, resp.StatusCode)
	assert.Contains(t, resp.ContentType, "rss+xml")
	assert.Contains(t, resp.Body, `<rss version="2.0"`)
	assert.Contains(t, resp.Body, "Automating Docker image builds")
}

func TestBlogArchiveUnknownFacetNotFound(t *testing.T) {
	code, _ := blogBody("/category/does-not-exist/")
	assert.Equal(t, 404, code)
}

func TestBlogArchiveNoSkipToContent(t *testing.T) {
	for _, p := range []string{"/category/ci-cd/", "/about/", "/automating-docker-image-builds-github-actions/", "/page/2/"} {
		_, body := blogBody(p)
		assert.False(t, strings.Contains(body, "Skip to content"), "path %s should not contain skip link", p)
	}
}
