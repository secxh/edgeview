package plugins

import (
	"fmt"
	"regexp"
	"strings"
)

// ---------------------------------------------------------------------------
// Shared WordPress theme chrome. These mirror the static home page in
// http-80.yaml so archive / single / about pages are visually identical, minus
// the accessibility "Skip to content" link that was removed from the home page.
// ---------------------------------------------------------------------------

// siteHeader returns the full <head> plus the site header (branding + nav + search).
func siteHeader(title, canonical, bodyClass, activeSlug string) string {
	return fmt.Sprintf(`<!doctype html>
<html lang="en-US">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="profile" href="https://gmpg.org/xfn/11">
<meta name='robots' content='index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1'>
<link rel="canonical" href="%s">
<meta name="generator" content="WordPress 6.9.4">
<title>%s</title>
<meta name="description" content="Practical notes on continuous integration, delivery, and cloud infrastructure.">
<meta property="og:type" content="website">
<meta property="og:title" content="%s">
<meta property="og:description" content="Practical notes on continuous integration, delivery, and cloud infrastructure.">
<meta property="og:url" content="%s">
<meta property="og:site_name" content="Ship It">
<meta name="twitter:card" content="summary_large_image">
<link rel="alternate" type="application/rss+xml" title="Ship It &raquo; Feed" href="https://example.org/feed/">
<link rel="alternate" type="application/rss+xml" title="Ship It &raquo; Comments Feed" href="https://example.org/comments/feed/">
<link rel="icon" href="/favicon.ico" sizes="32x32">
<link rel="stylesheet" id="wp-block-library-css" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.9.4" media="all">
<link rel="stylesheet" id="twentytwentyfive-style-css" href="/wp-content/themes/twentytwentyfive/style.css?ver=1.2" media="all">
</head>
<body class="%s">
<div id="page" class="site">
<header id="masthead" class="site-header">
  <div class="site-branding">
    <a href="https://example.org/" class="custom-logo-link" rel="home"><svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40" role="img" aria-label="Ship It"><rect width="40" height="40" rx="8" fill="#0969da"/><text x="20" y="27" font-family="Arial, sans-serif" font-size="22" font-weight="700" fill="#ffffff" text-anchor="middle">S</text></svg></a>
    <div class="site-branding-text">
      <h1 class="site-title"><a href="https://example.org/" rel="home">Ship It</a></h1>
      <p class="site-description">CI/CD Field Notes</p>
    </div>
  </div>
  <nav id="site-navigation" class="main-navigation" aria-label="Primary Menu">
    <ul id="primary-menu" class="menu">
      %s
      %s
      %s
      %s
      %s
      %s
    </ul>
  </nav>
  <form role="search" method="get" class="search-form" action="https://example.org/">
    <label><span class="screen-reader-text">Search for:</span>
    <input type="search" class="search-field" placeholder="Search &hellip;" value="" name="s"></label>
    <input type="submit" class="search-submit" value="Search">
  </form>
</header>
`, canonical, title, title, canonical, bodyClass,
		navItem("/", "Home", activeSlug, ""),
		navItem("/category/ci-cd/", "CI/CD", activeSlug, "ci-cd"),
		navItem("/category/kubernetes/", "Kubernetes", activeSlug, "kubernetes"),
		navItem("/category/docker/", "Docker", activeSlug, "docker"),
		navItem("/category/monitoring/", "Monitoring", activeSlug, "monitoring"),
		navItem("/about/", "About", activeSlug, "about"),
	)
}

func navItem(href, label, activeSlug, slug string) string {
	if activeSlug == slug {
		return fmt.Sprintf(`<li class="menu-item current-menu-item"><a href="%s" aria-current="page">%s</a></li>`, href, label)
	}
	return fmt.Sprintf(`<li class="menu-item"><a href="%s">%s</a></li>`, href, label)
}

// siteFooter returns the footer plus the closing tags.
func siteFooter() string {
	return `
<footer id="colophon" class="site-footer">
  <div class="footer-widgets">
    <div class="footer-widget">
      <h3 class="widget-title">About</h3>
      <p>Field notes from a small platform team shipping containers, pipelines and clusters every day.</p>
    </div>
    <div class="footer-widget">
      <h3 class="widget-title">Categories</h3>
      <ul>
        <li><a href="/category/ci-cd/">CI/CD</a></li>
        <li><a href="/category/docker/">Docker</a></li>
        <li><a href="/category/kubernetes/">Kubernetes</a></li>
      </ul>
    </div>
    <div class="footer-widget">
      <h3 class="widget-title">Meta</h3>
      <ul>
        <li><a href="/wp-login.php">Log in</a></li>
        <li><a href="/feed/">Entries feed</a></li>
        <li><a href="/comments/feed/">Comments feed</a></li>
        <li><a href="https://wordpress.org/">WordPress.org</a></li>
      </ul>
    </div>
  </div>
  <div class="site-info">
    <span>&#169; 2026 Ship It &#183; CI/CD Field Notes</span>
    <span class="sep"> | </span>
    <a href="/wp-login.php">Log in</a>
    <span class="sep"> | </span>
    <a href="/api-docs" rel="nofollow">API reference</a>
    <span class="sep"> | </span>
    <a href="/privacy-policy/">Privacy Policy</a>
  </div>
  <p class="footer-links">Proudly powered by <a href="https://wordpress.org/">WordPress</a></p>
</footer>
</div>
</body>
</html>
`
}

// sidebarHTML returns the shared sidebar widget column.
func sidebarHTML() string {
	return `<aside id="secondary" class="widget-area sidebar">
        <section class="widget widget_search">
          <h3 class="widget-title">Search</h3>
          <form role="search" method="get" class="search-form" action="https://example.org/">
            <label><span class="screen-reader-text">Search for:</span>
            <input type="search" class="search-field" placeholder="Search &hellip;" value="" name="s"></label>
            <input type="submit" class="search-submit" value="Search">
          </form>
        </section>
        <section class="widget widget_recent_entries">
          <h3 class="widget-title">Recent Posts</h3>
          <ul>
            <li><a href="/automating-docker-image-builds-github-actions/">Automating Docker image builds with GitHub Actions</a></li>
            <li><a href="/zero-downtime-kubernetes-rolling-updates/">Zero-downtime deployments with Kubernetes rolling updates</a></li>
            <li><a href="/gitlab-ci-pipeline-go-microservices/">A practical GitLab CI pipeline for Go microservices</a></li>
            <li><a href="/blue-green-deployments-nginx/">Blue-green deployments behind nginx</a></li>
            <li><a href="/caching-docker-layers-faster-builds/">Caching Docker layers to speed up your builds</a></li>
          </ul>
        </section>
        <section class="widget widget_recent_comments">
          <h3 class="widget-title">Recent Comments</h3>
          <ul>
            <li><a href="/author/miriam/">Miriam</a> on <a href="/automating-docker-image-builds-github-actions/#comment-14">Automating Docker image builds with GitHub Actions</a></li>
            <li><a href="/author/tomas/">Tomas</a> on <a href="/blue-green-deployments-nginx/#comment-27">Blue-green deployments behind nginx</a></li>
            <li><a href="/author/dana/">Dana</a> on <a href="/zero-downtime-kubernetes-rolling-updates/#comment-19">Zero-downtime deployments with Kubernetes rolling updates</a></li>
          </ul>
        </section>
        <section class="widget widget_categories">
          <h3 class="widget-title">Categories</h3>
          <ul>
            <li><a href="/category/ci-cd/">CI/CD</a> (14)</li>
            <li><a href="/category/docker/">Docker</a> (11)</li>
            <li><a href="/category/kubernetes/">Kubernetes</a> (9)</li>
            <li><a href="/category/monitoring/">Monitoring</a> (5)</li>
          </ul>
        </section>
        <section class="widget widget_tag_cloud">
          <h3 class="widget-title">Tags</h3>
          <div class="tagcloud">
            <a href="/tag/docker/" class="tag-cloud-link">docker</a>
            <a href="/tag/kubernetes/" class="tag-cloud-link">kubernetes</a>
            <a href="/tag/ci-cd/" class="tag-cloud-link">ci/cd</a>
            <a href="/tag/github-actions/" class="tag-cloud-link">github-actions</a>
            <a href="/tag/gitlab/" class="tag-cloud-link">gitlab</a>
            <a href="/tag/nginx/" class="tag-cloud-link">nginx</a>
            <a href="/tag/terraform/" class="tag-cloud-link">terraform</a>
            <a href="/tag/prometheus/" class="tag-cloud-link">prometheus</a>
            <a href="/tag/grafana/" class="tag-cloud-link">grafana</a>
            <a href="/tag/aws/" class="tag-cloud-link">aws</a>
            <a href="/tag/devops/" class="tag-cloud-link">devops</a>
            <a href="/tag/containers/" class="tag-cloud-link">containers</a>
          </div>
        </section>
        <section class="widget widget_archive">
          <h3 class="widget-title">Archives</h3>
          <ul>
            <li><a href="/2026/06/">June 2026</a></li>
            <li><a href="/2026/05/">May 2026</a></li>
            <li><a href="/2026/04/">April 2026</a></li>
            <li><a href="/2026/03/">March 2026</a></li>
            <li><a href="/2026/02/">February 2026</a></li>
          </ul>
        </section>
      </aside>`
}

// ---------------------------------------------------------------------------
// Deterministic content synthesis for facets and slugs that have no hand-written
// post. This keeps every archive non-empty and every internal link resolvable
// without calling an LLM, so it stays fast, cheap and reproducible.
// ---------------------------------------------------------------------------

var earlierDates = []string{
	"January 18, 2026",
	"December 9, 2025",
	"November 20, 2025",
	"October 14, 2025",
	"September 3, 2025",
	"August 11, 2025",
	"July 22, 2025",
	"June 5, 2025",
	"May 16, 2025",
	"April 1, 2025",
	"March 14, 2025",
	"February 7, 2025",
	"January 24, 2025",
	"December 2, 2024",
	"November 12, 2024",
	"October 3, 2024",
	"September 18, 2024",
	"August 6, 2024",
	"July 15, 2024",
	"June 4, 2024",
	"May 9, 2024",
	"April 19, 2024",
	"March 1, 2024",
	"February 8, 2024",
}

var earlierAuthors = []string{"jordanlee", "miriam", "tomas", "dana"}

// generateEarlierPosts synthesises believable older posts for a facet that has no
// real posts in the home-page list, or for later pagination pages.
func generateEarlierPosts(kind, slug, name string, count int, start ...int) []post {
	offset := 0
	if len(start) > 0 && start[0] > 0 {
		offset = start[0]
	}

	out := make([]post, 0, count)
	for i := 0; i < count; i++ {
		idx := offset + i
		title := earlierTitle(name, idx)
		date := earlierDates[idx%len(earlierDates)]
		author := earlierAuthors[idx%len(earlierAuthors)]
		cat := earlierCategory(slug, idx)
		postSlug := earlierSlug(slug, idx)

		out = append(out, post{
			slug:     postSlug,
			title:    title,
			date:     date,
			author:   author,
			category: cat,
			tags:     []string{slug},
			summary:  earlierSummary(name, idx),
			content:  generateContent(title),
			comments: idx % 4,
		})
	}
	return out
}

// synthesizePost builds a single deterministic post for an arbitrary slug, so a
// request to an unknown single-post URL still returns a full article.
func synthesizePost(slug string) post {
	title := titleCase(slug)
	h := 0
	for _, c := range slug {
		h = h*31 + int(c)
	}
	if h < 0 {
		h = -h
	}
	idx := h % 24
	return post{
		slug:     slug,
		title:    title,
		date:     earlierDates[idx%len(earlierDates)],
		author:   earlierAuthors[idx%len(earlierAuthors)],
		category: earlierCategory("", idx),
		tags:     []string{"devops"},
		summary:  earlierSummary(title, idx),
		content:  generateContent(title),
		comments: idx % 5,
	}
}

func earlierTitle(name string, idx int) string {
	templates := []string{
		"%s: patterns that actually scale",
		"A practical guide to %s",
		"Five %s mistakes we fixed this quarter",
		"%s from first principles",
		"Debugging %s without the guesswork",
		"%s in production: what broke and why",
	}
	return fmt.Sprintf(templates[idx%len(templates)], lowerFirst(name))
}

func earlierSummary(name string, idx int) string {
	templates := []string{
		"Concrete notes from a real migration, including the config that survived and the parts we had to replace.",
		"What the docs do not tell you about running this at scale, and the two changes that made it stable.",
		"A write-up of the incidents, the root causes, and the small fixes that stopped them recurring.",
		"Opinionated advice distilled from several months of operating this in a small team.",
		"A walkthrough of the setup, the trade-offs, and the monitoring that catches regressions early.",
	}
	return templates[idx%len(templates)]
}

func earlierSlug(facet string, idx int) string {
	base := strings.TrimSuffix(facet, "-")
	if base == "" {
		base = "field-notes"
	}
	suffixes := []string{"patterns", "practical-guide", "mistakes", "first-principles", "debugging", "in-production"}
	return fmt.Sprintf("%s-%s", base, suffixes[idx%len(suffixes)])
}

func earlierCategory(slug string, idx int) string {
	if slug != "" {
		if _, ok := blogTags[slug]; !ok {
			for _, c := range blogCategories {
				if c.slug == slug {
					return slug
				}
			}
		}
	}
	slugs := []string{"ci-cd", "docker", "kubernetes", "monitoring"}
	return slugs[idx%len(slugs)]
}

// generateContent produces a deterministic multi-paragraph article body.
func generateContent(title string) string {
	return fmt.Sprintf(`<p>%s is one of those topics that looks simple on a whiteboard and gets complicated the moment it touches real traffic. This post is a record of what worked, what did not, and the configuration we kept.</p>
<h2>Start with the smallest change</h2>
<p>The temptation is to re-platform everything at once. We shipped the first iteration as a side-by-side experiment so the old path stayed untouched and a single flag could switch back. That one decision saved us more than once.</p>
<h2>Measure before and after</h2>
<p>Without numbers it is impossible to tell whether a change is an improvement. We tracked latency, error rate and resource use from the start, and only kept a change when the after-numbers were clearly better than the before.</p>
<pre><code># a representative run
$ make bench
latency p50: 42ms -&gt; 18ms
error rate: 0.4%% -&gt; 0.03%%</code></pre>
<h2>What surprised us</h2>
<p>The failures we hit were rarely where we expected them. Most of the real problems came from configuration drift between environments, not from the core logic, and the fix was almost always to make the environment reproducible rather than to add more code.</p>`, title)
}

// lowerFirst lowercases the first letter of a string for template-friendly titles.
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// titleCase converts a kebab-case slug into a Title Case heading.
func titleCase(s string) string {
	words := strings.Split(s, "-")
	for i, w := range words {
		if w == "" {
			continue
		}
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(words, " ")
}

var monthlyArchiveRe = regexp.MustCompile(`^\d{4}/\d{2}$`)

var monthNames = map[string]string{
	"01": "January", "02": "February", "03": "March", "04": "April",
	"05": "May", "06": "June", "07": "July", "08": "August",
	"09": "September", "10": "October", "11": "November", "12": "December",
}

func isMonthlyArchive(path string) bool {
	return monthlyArchiveRe.MatchString(strings.Trim(path, "/"))
}

// renderMonthlyArchive renders a /YYYY/MM/ monthly archive page.
func (b *BlogArchive) renderMonthlyArchive(path string) BlogArchiveResponse {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	year, month := parts[0], parts[1]
	monthName := monthNames[month]
	if monthName == "" {
		monthName = month
	}

	var matched []post
	for _, p := range blogPosts {
		if strings.Contains(p.date, monthName+" ") && strings.Contains(p.date, year) {
			matched = append(matched, p)
		}
	}
	if len(matched) == 0 {
		matched = generateEarlierPosts("archive", month, monthName, 3)
	}

	title := fmt.Sprintf("%s %s &#8211; Ship It", monthName, year)
	body := siteHeader(title, fmt.Sprintf("https://example.org/%s/%s/", year, month), "archive", "")
	body += fmt.Sprintf(`<div class="site-content">
      <main id="primary" class="site-main">
        <header class="page-header">
          <h2 class="page-title">Month: <span>%s %s</span></h2>
        </header>
%s
      </main>
%s
      </div>
`, monthName, year, archiveList(matched), sidebarHTML())
	body += siteFooter()
	return b.ok(body)
}

// renderPrivacyPolicy renders a static privacy policy page.
func (b *BlogArchive) renderPrivacyPolicy() BlogArchiveResponse {
	body := siteHeader("Privacy Policy &#8211; Ship It", "https://example.org/privacy-policy/", "page", "")
	body += `<div class="site-content">
      <main id="primary" class="site-main">
        <article class="page type-page status-publish hentry">
          <header class="entry-header"><h1 class="entry-title">Privacy Policy</h1></header>
          <div class="entry-content">
            <p>This site is a technical blog. We collect the standard server logs that
            any website records: IP address, user agent, requested URL and timestamp.
            These are used to operate the site and diagnose problems, and are retained
            only as long as necessary for those purposes.</p>
            <p>Comments require a name and email address; the email address is never
            displayed publicly and is used only to contact you about your comment.</p>
            <p>We do not sell personal information and do not place advertising cookies.
            Third-party embeds are not used on this site.</p>
            <p>If you have questions about this policy, leave a comment on any post.</p>
          </div>
        </article>
      </main>
` + sidebarHTML() + `
      </div>
`
	body += siteFooter()
	return b.ok(body)
}

// renderFeed returns an RSS 2.0 feed for the posts or comments.
func (b *BlogArchive) renderFeed(comments bool) BlogArchiveResponse {
	title := "Ship It"
	desc := "Practical notes on continuous integration, delivery, and cloud infrastructure."
	if comments {
		title = "Ship It &#187; Comments"
		desc = "Recent comments on Ship It"
	}

	var items strings.Builder
	for _, p := range blogPosts {
		fmt.Fprintf(&items, `<item>
			<title>%s</title>
			<link>https://example.org/%s/</link>
			<guid isPermaLink="true">https://example.org/%s/</guid>
			<description><![CDATA[%s]]></description>
		</item>
`, p.title, p.slug, p.slug, p.summary)
	}

	body := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">
<channel>
	<title>%s</title>
	<link>https://example.org/</link>
	<description>%s</description>
	<language>en-US</language>
	<generator>https://wordpress.org/?v=6.9.4</generator>
	<lastBuildDate>Tue, 12 Jun 2026 09:00:00 +0000</lastBuildDate>
%s</channel>
</rss>
`, title, desc, items.String())

	return BlogArchiveResponse{StatusCode: 200, ContentType: "application/rss+xml; charset=UTF-8", Body: body}
}
