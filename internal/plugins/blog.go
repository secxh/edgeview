package plugins

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// BlogArchivePluginName is the registry identifier for the BlogArchive HTTP plugin.
//
// It renders the WordPress "Ship It — CI/CD Field Notes" archive surfaces that the
// static home page links to but that had no matching command before: category,
// tag and author archives, single post pages, pagination and the about page. Every
// response is fully deterministic so repeated crawls are stable and cheap.
const BlogArchivePluginName = "BlogArchive"

// post is one fake WordPress post.
type post struct {
	slug     string
	title    string
	date     string
	author   string
	category string   // category slug
	tags     []string // tag slugs
	summary  string   // archive/home excerpt
	content  string   // full HTML body for the single-post view
	comments int
}

type category struct {
	slug  string
	name  string
	count int
}

// Site-wide content model. The five posts below are exactly the ones listed on the
// static home page, so every internal link resolves to a matching single-post page.
var blogPosts = []post{
	{
		slug:     "automating-docker-image-builds-github-actions",
		title:    "Automating Docker image builds with GitHub Actions",
		date:     "June 12, 2026",
		author:   "jordanlee",
		category: "ci-cd",
		tags:     []string{"github-actions", "docker"},
		summary:  "BuildKit caching, multi-stage Dockerfiles and reusable workflows cut our image build from nine minutes to under two. The reusable workflow logs in to the registry and pushes a tagged image only when the cache misses.",
		content: `<p>Every push used to rebuild the world. A full <code>docker build</code> from a clean cache was taking about nine minutes on our CI runners, and most of that time was spent re-downloading the same Go modules and base layers over and over. The fix was not a bigger runner — it was teaching the build to stop repeating work it had already done.</p>
<h2>Multi-stage builds</h2>
<p>We split the image into a build stage and a tiny runtime stage. The build stage compiles the binary with the full toolchain; the runtime stage copies only the compiled artifact. That alone shrank the final image from 1.1&nbsp;GB to about 40&nbsp;MB and meant the base layers stayed identical between runs.</p>
<pre><code>FROM golang:1.22 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/server ./cmd/server

FROM alpine:3.20
COPY --from=build /out/server /usr/local/bin/server
ENTRYPOINT ["/usr/local/bin/server"]</code></pre>
<h2>Reusable workflow with cache</h2>
<p>BuildKit&rsquo;s cache mounts keep <code>go mod download</code> and the layer cache alive across jobs. The reusable workflow logs in to the registry, then pushes a tagged image only when the cache actually misses, so most merges ship without touching the registry at all. Nine minutes is now under two.</p>`,
		comments: 3,
	},
	{
		slug:     "zero-downtime-kubernetes-rolling-updates",
		title:    "Zero-downtime deployments with Kubernetes rolling updates",
		date:     "May 28, 2026",
		author:   "jordanlee",
		category: "kubernetes",
		tags:     []string{"kubernetes", "deployments"},
		summary:  "Readiness probes, a sensible maxUnavailable and a pod disruption budget keep traffic flowing while the rollout replaces pods one at a time.",
		content: `<p>Kubernetes rolls out a Deployment by replacing pods one at a time, but the defaults are not enough to guarantee zero downtime. Without a readiness probe the scheduler happily sends traffic to a pod that has not finished booting, and a naive <code>maxUnavailable</code> can briefly drop below your desired replica count under load.</p>
<h2>Readiness before traffic</h2>
<p>The most important change is a readiness probe that only flips green once the process can actually serve. We point it at a lightweight <code>/healthz</code> endpoint that verifies the config was loaded and the database connection is established.</p>
<pre><code>readinessProbe:
  httpGet:
    path: /healthz
    port: 8080
  initialDelaySeconds: 3
  periodSeconds: 5</code></pre>
<h2>Budgets and limits</h2>
<p>We cap <code>maxUnavailable: 0</code> and add a <code>maxSurge: 1</code> so the rollout never dips below capacity, then back it with a PodDisruptionBudget that refuses to evict the last live replicas during a node drain. Rolling updates became boring, which is exactly what we wanted.</p>`,
		comments: 7,
	},
	{
		slug:     "gitlab-ci-pipeline-go-microservices",
		title:    "A practical GitLab CI pipeline for Go microservices",
		date:     "April 15, 2026",
		author:   "jordanlee",
		category: "ci-cd",
		tags:     []string{"gitlab", "go"},
		summary:  "Lint, test, build and push a Go service in GitLab CI with a cached module directory and a fast feedback loop.",
		content: `<p>A Go microservice does not need much of a pipeline, but the few stages it does need should run in seconds. Our GitLab CI file does four things in order: lint, test, build, and push. Keeping each stage small keeps the feedback loop tight.</p>
<h2>Cache the module directory</h2>
<p>The single biggest win is caching the Go module cache so every job does not re-download the world. We key the cache on <code>go.sum</code> so a dependency change invalidates it automatically.</p>
<pre><code>variables:
  GOMODCACHE: $CI_PROJECT_DIR/.modcache

go-cache:
  cache:
    key: $CI_COMMIT_REF_SLUG
    paths:
      - .modcache</code></pre>
<h2>Stages that fail fast</h2>
<p><code>go vet</code> and <code>golangci-lint</code> run first, then <code>go test ./...</code> with the race detector, then a scratch build and a registry push only on the default branch. Most feedback lands in under a minute.</p>`,
		comments: 0,
	},
	{
		slug:     "blue-green-deployments-nginx",
		title:    "Blue-green deployments behind nginx",
		date:     "March 2, 2026",
		author:   "jordanlee",
		category: "ci-cd",
		tags:     []string{"nginx", "blue-green"},
		summary:  "A minimal blue-green setup using two upstreams and a one-line switch, plus how we roll back in seconds.",
		content: `<p>Blue-green is not a product, it is a naming convention plus a switch. We run two identical backends and flip traffic between them by editing one nginx <code>upstream</code> block. There is no migration dance and rollback is a one-line revert.</p>
<h2>Two upstreams, one switch</h2>
<p>Each release gets its own upstream. Traffic goes to <code>blue</code> by default; a deploy warms up <code>green</code> on the same machine or a fresh one, then the switch points the server block at it.</p>
<pre><code>upstream app {
    server 10.0.1.10:8080; # blue
}
# switch to green by replacing the server line
# server 10.0.1.11:8080;</code></pre>
<h2>Rollback in seconds</h2>
<p>Because the previous version stays running, rolling back means pointing the upstream back and reloading nginx. Health checks against <code>/healthz</code> catch a bad release before we flip anything.</p>`,
		comments: 12,
	},
	{
		slug:     "caching-docker-layers-faster-builds",
		title:    "Caching Docker layers to speed up your builds",
		date:     "February 10, 2026",
		author:   "jordanlee",
		category: "docker",
		tags:     []string{"docker", "buildkit"},
		summary:  "Ordering COPY statements and using cache mounts to keep the slow steps out of every build.",
		content: `<p>Docker caches layers in order, so the way you write your Dockerfile decides how much of a rebuild you pay for. Two habits removed most of the repeated work from our images: ordering the COPY statements, and using BuildKit cache mounts for package downloads.</p>
<h2>Order the COPYs</h2>
<p>Copy the files that change least often first. Dependencies go in before the source tree, so a one-line source change does not re-run the expensive dependency install step.</p>
<pre><code>COPY package.json package-lock.json ./
RUN npm ci
COPY . .</code></pre>
<h2>Cache mounts for the slow parts</h2>
<p>BuildKit&rsquo;s <code>--mount=type=cache</code> keeps package and module caches outside the image and reuses them across builds, so the slow download happens once. Combined with a tight <code>.dockerignore</code>, incremental builds dropped from minutes to seconds.</p>`,
		comments: 5,
	},
}

var blogCategories = []category{
	{slug: "ci-cd", name: "CI/CD", count: 14},
	{slug: "docker", name: "Docker", count: 11},
	{slug: "kubernetes", name: "Kubernetes", count: 9},
	{slug: "monitoring", name: "Monitoring", count: 5},
}

var blogTags = map[string]string{
	"docker":         "docker",
	"kubernetes":     "kubernetes",
	"ci-cd":          "ci/cd",
	"github-actions": "github-actions",
	"gitlab":         "gitlab",
	"nginx":          "nginx",
	"terraform":      "terraform",
	"prometheus":     "prometheus",
	"grafana":        "grafana",
	"aws":            "aws",
	"devops":         "devops",
	"containers":     "containers",
	"deployments":    "deployments",
	"go":             "go",
	"blue-green":     "blue-green",
	"buildkit":       "buildkit",
}

var blogAuthors = map[string]string{
	"jordanlee": "Jordan Lee",
	"miriam":    "Miriam",
	"tomas":     "Tomas",
	"dana":      "Dana",
}

// BlogArchive renders WordPress archive surfaces for the decoy blog.
type BlogArchive struct{}

// BlogArchiveResponse holds a generated HTTP response for a blog request.
type BlogArchiveResponse struct {
	StatusCode  int
	ContentType string
	Body        string
	Headers     map[string]string
}

// HandleRequest dispatches a request to the matching blog surface.
func (b *BlogArchive) HandleRequest(r *http.Request) BlogArchiveResponse {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	switch {
	case strings.HasPrefix(path, "/category/"):
		return b.renderArchive("category", strings.TrimPrefix(path, "/category/"))
	case strings.HasPrefix(path, "/tag/"):
		return b.renderArchive("tag", strings.TrimPrefix(path, "/tag/"))
	case strings.HasPrefix(path, "/author/"):
		return b.renderArchive("author", strings.TrimPrefix(path, "/author/"))
	case strings.HasPrefix(path, "/page/"):
		return b.renderPaged(strings.TrimPrefix(path, "/page/"))
	case path == "/about":
		return b.renderAbout()
	case path == "/privacy-policy":
		return b.renderPrivacyPolicy()
	case path == "/feed":
		return b.renderFeed(false)
	case path == "/comments/feed":
		return b.renderFeed(true)
	case isMonthlyArchive(path):
		return b.renderMonthlyArchive(path)
	default:
		return b.renderPost(strings.Trim(path, "/"))
	}
}

// renderArchive renders a category, tag or author archive page.
func (b *BlogArchive) renderArchive(kind, slug string) BlogArchiveResponse {
	name, ok := b.facetName(kind, slug)
	if !ok {
		return b.notFound()
	}

	// Real posts matching this facet.
	matched := b.matchFacet(kind, slug)
	if len(matched) == 0 {
		// Facets with no posts in the home-page list (e.g. monitoring, terraform)
		// still need a non-empty, believable archive, so we synthesise older posts.
		matched = generateEarlierPosts(kind, slug, name, 3)
	}

	title := name
	switch kind {
	case "category":
		title = fmt.Sprintf("%s &#8211; Ship It", name)
	case "tag":
		title = fmt.Sprintf("%s &#8211; Ship It", name)
	case "author":
		title = fmt.Sprintf("%s &#8211; Ship It", name)
	}

	body := siteHeader(title, b.canonical(kind, slug), "archive", slug)
	body += fmt.Sprintf(`<div class="site-content">
      <main id="primary" class="site-main">
        <header class="page-header">
          <h2 class="page-title">%s</h2>
        </header>
%s
      </main>
%s
      </div>
`, name, archiveList(matched), sidebarHTML())
	body += siteFooter()
	return b.ok(body)
}

// renderPost renders a single post page. Known posts use their hand-written body;
// any other slug resolves to a deterministic generated article so no internal link
// ever dead-ends on a 404.
func (b *BlogArchive) renderPost(slug string) BlogArchiveResponse {
	p, ok := findPost(slug)
	if !ok {
		p = synthesizePost(slug)
	}

	title := fmt.Sprintf("%s &#8211; Ship It", p.title)
	body := siteHeader(title, "https://example.org/"+slug+"/", "single", p.category)
	body += fmt.Sprintf(`<div class="site-content">
      <main id="primary" class="site-main">
        <article class="post type-post status-publish format-standard hentry">
          <header class="entry-header">
            <h1 class="entry-title">%s</h1>
            <div class="entry-meta"><span class="posted-on">%s</span> by <span class="author vcard"><a class="url fn n" href="/author/%s/">%s</a></span> in <a href="/category/%s/" rel="category tag">%s</a></div>
          </header>
          <div class="entry-content">
%s
          </div>
          <footer class="entry-footer">
            <span class="cat-links">Posted in <a href="/category/%s/" rel="category tag">%s</a></span>
            %s
            %s
          </footer>
        </article>
      </main>
%s
      </div>
`, p.title, p.date, p.author, authorName(p.author), p.category, categoryName(p.category),
		p.content, p.category, categoryName(p.category),
		tagsLinks(p.tags), commentsLink(p), sidebarHTML())
	body += siteFooter()
	return b.ok(body)
}

// renderPaged renders the second and later pages of the home list.
func (b *BlogArchive) renderPaged(n string) BlogArchiveResponse {
	page := 1
	if v, err := strconv.Atoi(n); err == nil && v > 0 {
		page = v
	}
	if page < 2 {
		page = 2
	}

	// Home shows the five latest posts; later pages show synthesised older ones.
	start := (page - 2) * 5
	older := generateEarlierPosts("page", "", "Older posts", 5, start)

	body := siteHeader(fmt.Sprintf("Ship It &#8211; Page %d", page), fmt.Sprintf("https://example.org/page/%d/", page), "home blog", "")
	body += fmt.Sprintf(`<div class="site-content">
      <main id="primary" class="site-main">
        <header class="page-header">
          <h2 class="page-title">Latest Posts &#8211; Page %d</h2>
        </header>
%s
        <nav class="navigation pagination" aria-label="Posts">
          <div class="nav-links">%s</div>
        </nav>
      </main>
%s
      </div>
`, page, archiveList(older), pagedLinks(page), sidebarHTML())
	body += siteFooter()
	return b.ok(body)
}

// renderAbout renders the About page.
func (b *BlogArchive) renderAbout() BlogArchiveResponse {
	body := siteHeader("About &#8211; Ship It", "https://example.org/about/", "page", "")
	body += `<div class="site-content">
      <main id="primary" class="site-main">
        <article class="page type-page status-publish hentry">
          <header class="entry-header"><h1 class="entry-title">About</h1></header>
          <div class="entry-content">
            <p>Ship It is the field notebook of a small platform team. We write about the
            things we actually run every day: continuous integration and delivery, containers,
            Kubernetes, and the monitoring that keeps it all honest.</p>
            <p>The posts here are concrete and opinionated. If a change made a build faster or
            a deployment safer, we write down the numbers and the config that produced them.
            Nothing here is sponsored, and we link to the tools we use because we use them.</p>
            <p>Questions and corrections are welcome &#8212; reach us through the comments on
            any post.</p>
          </div>
        </article>
      </main>
` + sidebarHTML() + `
      </div>
`
	body += siteFooter()
	return b.ok(body)
}

func (b *BlogArchive) notFound() BlogArchiveResponse {
	body := `<!doctype html><html><head><meta name="generator" content="WordPress 6.9.4"><title>Page not found &#8212; Ship It</title></head><body><h1>Page not found</h1><p>The requested URL was not found on this server.</p></body></html>`
	return BlogArchiveResponse{StatusCode: 404, ContentType: "text/html; charset=UTF-8", Body: body}
}

func (b *BlogArchive) ok(body string) BlogArchiveResponse {
	return BlogArchiveResponse{StatusCode: 200, ContentType: "text/html; charset=UTF-8", Body: body}
}

// facetName returns the human-readable name for a facet slug.
func (b *BlogArchive) facetName(kind, slug string) (string, bool) {
	switch kind {
	case "category":
		for _, c := range blogCategories {
			if c.slug == slug {
				return c.name, true
			}
		}
	case "tag":
		if n, ok := blogTags[slug]; ok {
			return n, true
		}
	case "author":
		if n, ok := blogAuthors[slug]; ok {
			return n, true
		}
	}
	return "", false
}

// matchFacet returns the real posts that belong to a facet.
func (b *BlogArchive) matchFacet(kind, slug string) []post {
	var out []post
	for _, p := range blogPosts {
		switch kind {
		case "category":
			if p.category == slug {
				out = append(out, p)
			}
		case "tag":
			for _, t := range p.tags {
				if t == slug {
					out = append(out, p)
					break
				}
			}
		case "author":
			if p.author == slug {
				out = append(out, p)
			}
		}
	}
	return out
}

func (b *BlogArchive) canonical(kind, slug string) string {
	return fmt.Sprintf("https://example.org/%s/%s/", kind, slug)
}

func findPost(slug string) (post, bool) {
	for _, p := range blogPosts {
		if p.slug == slug {
			return p, true
		}
	}
	return post{}, false
}

func authorName(slug string) string {
	if n, ok := blogAuthors[slug]; ok {
		return n
	}
	return titleCase(slug)
}

func categoryName(slug string) string {
	for _, c := range blogCategories {
		if c.slug == slug {
			return c.name
		}
	}
	return titleCase(slug)
}

func tagsLinks(tags []string) string {
	if len(tags) == 0 {
		return ""
	}
	var parts []string
	for _, t := range tags {
		name := t
		if n, ok := blogTags[t]; ok {
			name = n
		}
		parts = append(parts, fmt.Sprintf(`<a href="/tag/%s/" rel="tag">%s</a>`, t, name))
	}
	return `<span class="tags-links">Tagged ` + strings.Join(parts, ", ") + `</span>`
}

func commentsLink(p post) string {
	if p.comments > 0 {
		return fmt.Sprintf(`<span class="comments-link"><a href="/%s/#comments">%d Comments</a></span>`, p.slug, p.comments)
	}
	return fmt.Sprintf(`<span class="comments-link"><a href="/%s/#respond">Leave a comment</a></span>`, p.slug)
}

// archiveList renders a list of posts in home/archive style.
func archiveList(posts []post) string {
	var b strings.Builder
	for i, p := range posts {
		fmt.Fprintf(&b, `        <article id="post-%d" class="post type-post status-publish format-standard hentry">
          <header class="entry-header">
            <h2 class="entry-title"><a href="/%s/" rel="bookmark">%s</a></h2>
            <div class="entry-meta"><span class="posted-on">%s</span> by <span class="author vcard"><a class="url fn n" href="/author/%s/">%s</a></span> in <a href="/category/%s/" rel="category tag">%s</a></div>
          </header>
          <div class="entry-summary"><p>%s</p></div>
          <footer class="entry-footer">
            <span class="cat-links">Posted in <a href="/category/%s/" rel="category tag">%s</a></span>
            %s
            %s
          </footer>
        </article>
`, i+1, p.slug, p.title, p.date, p.author, authorName(p.author), p.category, categoryName(p.category),
			p.summary, p.category, categoryName(p.category), tagsLinks(p.tags), commentsLink(p))
	}
	return b.String()
}

func pagedLinks(page int) string {
	prev := ""
	if page > 2 {
		prev = fmt.Sprintf(`<a class="prev page-numbers" href="/page/%d/">&laquo; Newer posts</a>`, page-1)
	}
	next := fmt.Sprintf(`<a class="next page-numbers" href="/page/%d/">Older posts &raquo;</a>`, page+1)
	return prev + next
}
