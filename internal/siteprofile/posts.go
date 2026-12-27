package siteprofile

import (
	"html"
	"strings"
)

// Post is one editable article on the decoy blog. Slug stays fixed so existing
// links keep resolving after the operator rewrites the copy.
type Post struct {
	Slug    string `json:"slug"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
	Body    string `json:"body"`
}

// Template is a ready-made site identity the operator can apply in one step.
type Template struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	SiteName    string `json:"site_name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
	About       string `json:"about"`
	Footer      string `json:"footer"`
	Author      string `json:"author"`
	Posts       []Post `json:"posts"`
}

type postSeed struct {
	Post
	html string
}

const defaultAuthor = "jordanlee"

var shippedPosts = []postSeed{
	{
		Post: Post{
			Slug:    "automating-docker-image-builds-github-actions",
			Title:   "Automating Docker image builds with GitHub Actions",
			Summary: "BuildKit caching, multi-stage Dockerfiles and reusable workflows cut our image build from nine minutes to under two. The reusable workflow logs in to the registry and pushes a tagged image only when the cache misses.",
			Body:    "Every push used to rebuild the world. A full docker build from a clean cache was taking about nine minutes on our CI runners.\n\nWe split the image into a build stage and a tiny runtime stage, then kept the BuildKit cache alive across jobs. Nine minutes is now under two.",
		},
		html: `<p>Every push used to rebuild the world. A full <code>docker build</code> from a clean cache was taking about nine minutes on our CI runners, and most of that time was spent re-downloading the same Go modules and base layers over and over. The fix was not a bigger runner — it was teaching the build to stop repeating work it had already done.</p>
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
	},
	{
		Post: Post{
			Slug:    "zero-downtime-kubernetes-rolling-updates",
			Title:   "Zero-downtime deployments with Kubernetes rolling updates",
			Summary: "Readiness probes, a sensible maxUnavailable and a pod disruption budget keep traffic flowing while the rollout replaces pods one at a time.",
			Body:    "Kubernetes rolls out a Deployment by replacing pods one at a time, but the defaults are not enough to guarantee zero downtime.\n\nA readiness probe, a capped maxUnavailable and a pod disruption budget keep traffic on pods that can actually serve.",
		},
		html: `<p>Kubernetes rolls out a Deployment by replacing pods one at a time, but the defaults are not enough to guarantee zero downtime. Without a readiness probe the scheduler happily sends traffic to a pod that has not finished booting, and a naive <code>maxUnavailable</code> can briefly drop below your desired replica count under load.</p>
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
	},
	{
		Post: Post{
			Slug:    "gitlab-ci-pipeline-go-microservices",
			Title:   "A practical GitLab CI pipeline for Go microservices",
			Summary: "Lint, test, build and push a Go service in GitLab CI with a cached module directory and a fast feedback loop.",
			Body:    "A Go microservice does not need much of a pipeline, but the stages it does need should run in seconds.\n\nWe cache the module directory, fail fast on vet and tests, and push an image only from the default branch.",
		},
		html: `<p>A Go microservice does not need much of a pipeline, but the few stages it does need should run in seconds. Our GitLab CI file does four things in order: lint, test, build, and push. Keeping each stage small keeps the feedback loop tight.</p>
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
	},
	{
		Post: Post{
			Slug:    "blue-green-deployments-nginx",
			Title:   "Blue-green deployments behind nginx",
			Summary: "A minimal blue-green setup using two upstreams and a one-line switch, plus how we roll back in seconds.",
			Body:    "Blue-green is a naming convention plus a switch. Two identical backends stay up, and traffic moves by editing one nginx upstream.\n\nRollback is pointing that upstream back at the previous group and reloading.",
		},
		html: `<p>Blue-green is not a product, it is a naming convention plus a switch. We run two identical backends and flip traffic between them by editing one nginx <code>upstream</code> block. There is no migration dance and rollback is a one-line revert.</p>
<h2>Two upstreams, one switch</h2>
<p>Each release gets its own upstream. Traffic goes to <code>blue</code> by default; a deploy warms up <code>green</code> on the same machine or a fresh one, then the switch points the server block at it.</p>
<pre><code>upstream app {
    server 10.0.1.10:8080; # blue
}
# switch to green by replacing the server line
# server 10.0.1.11:8080;</code></pre>
<h2>Rollback in seconds</h2>
<p>Because the previous version stays running, rolling back means pointing the upstream back and reloading nginx. Health checks against <code>/healthz</code> catch a bad release before we flip anything.</p>`,
	},
	{
		Post: Post{
			Slug:    "caching-docker-layers-faster-builds",
			Title:   "Caching Docker layers to speed up your builds",
			Summary: "Ordering COPY statements and using cache mounts to keep the slow steps out of every build.",
			Body:    "Docker caches layers in order, so the Dockerfile decides how much of a rebuild you pay for.\n\nCopy files that change least often first, and keep package caches in BuildKit mounts so the slow download happens once.",
		},
		html: `<p>Docker caches layers in order, so the way you write your Dockerfile decides how much of a rebuild you pay for. Two habits removed most of the repeated work from our images: ordering the COPY statements, and using BuildKit cache mounts for package downloads.</p>
<h2>Order the COPYs</h2>
<p>Copy the files that change least often first. Dependencies go in before the source tree, so a one-line source change does not re-run the expensive dependency install step.</p>
<pre><code>COPY package.json package-lock.json ./
RUN npm ci
COPY . .</code></pre>
<h2>Cache mounts for the slow parts</h2>
<p>BuildKit&rsquo;s <code>--mount=type=cache</code> keeps package and module caches outside the image and reuses them across builds, so the slow download happens once. Combined with a tight <code>.dockerignore</code>, incremental builds dropped from minutes to seconds.</p>`,
	},
}

func defaultPosts() []Post {
	out := make([]Post, len(shippedPosts))
	for i, p := range shippedPosts {
		out[i] = p.Post
	}
	return out
}

// Templates returns the built-in site identities.
func Templates() []Template {
	return []Template{
		{
			ID: "ship-it", Name: "运维博客",
			SiteName: DefaultSiteName, Tagline: DefaultTagline, Description: DefaultDescription,
			About: DefaultAbout, Footer: DefaultFooter, Author: defaultAuthor, Posts: defaultPosts(),
		},
		{
			ID: "harbor-docs", Name: "内部文档站",
			SiteName: "Harbor Docs", Tagline: "Platform handbook",
			Description: "Internal notes for the platform team: runbooks, service ownership, and change records.",
			About:       "Harbor Docs is the handbook the platform team actually uses. Pages stay short, name an owner, and say what to do when a deploy goes wrong.",
			Footer:      "Harbor Docs is maintained by the platform group.",
			Author:      "mayachen",
			Posts: []Post{
				{Slug: shippedPosts[0].Slug, Title: "How we publish the service catalog", Summary: "Each service page names an owner, a repo, and the on-call rotation.", Body: "The catalog is the first place we look during an incident.\n\nEvery service page lists the owner, the repository, and the dashboard that shows whether the last deploy is healthy."},
				{Slug: shippedPosts[1].Slug, Title: "Runbook for a stuck rollout", Summary: "Pause the rollout, check readiness, and only then decide whether to roll back.", Body: "A stuck rollout is usually a readiness probe that never turns green.\n\nPause the deployment, read the probe failures, and roll back only after the previous revision is confirmed healthy."},
				{Slug: shippedPosts[2].Slug, Title: "Change record for the API gateway", Summary: "What changed, who approved it, and how to undo it.", Body: "Gateway changes go through a short change record.\n\nThe record names the ticket, the approver, and the exact config revision to restore."},
				{Slug: shippedPosts[3].Slug, Title: "Who owns the staging cluster", Summary: "Staging is shared, so ownership and quiet hours are written down.", Body: "Staging belongs to the platform group during the day and to the release train after 18:00.\n\nIf a namespace is left behind, the owner on the catalog page is the person to ask."},
				{Slug: shippedPosts[4].Slug, Title: "Where logs and dashboards live", Summary: "The handbook points at the log view and the dashboard for each service.", Body: "We do not keep a second copy of the logs in the handbook.\n\nEach page links to the log view and the dashboard the on-call engineer should open first."},
			},
		},
		{
			ID: "northline-status", Name: "服务状态页",
			SiteName: "Northline Status", Tagline: "Service notes",
			Description: "Current status and recent maintenance notes for Northline services.",
			About:       "Northline Status publishes what changed, what is degraded, and when the next maintenance window starts.",
			Footer:      "Northline Status is updated by the operations desk.",
			Author:      "opsdesk",
			Posts: []Post{
				{Slug: shippedPosts[0].Slug, Title: "API latency returned to normal", Summary: "The morning latency spike is resolved. Error rates stayed inside the budget.", Body: "API latency rose for eighteen minutes after a cache flush.\n\nThe cache has been rebuilt and latency is back inside the normal band."},
				{Slug: shippedPosts[1].Slug, Title: "Scheduled maintenance on Sunday", Summary: "The database failover test starts at 02:00 UTC and should finish within forty minutes.", Body: "We will fail the primary database over to the standby and back again.\n\nWrites may pause briefly. Read traffic stays on the replica."},
				{Slug: shippedPosts[2].Slug, Title: "Build queue delay", Summary: "The build queue is longer than usual while a runner pool is replaced.", Body: "Two runners were drained for replacement.\n\nNew jobs are waiting longer than usual. The queue should drain after the replacement pool joins."},
				{Slug: shippedPosts[3].Slug, Title: "CDN cache purge completed", Summary: "The purge finished and static assets are being served from the new release.", Body: "The content network finished purging the previous asset set.\n\nBrowsers that still show the old files should refresh once."},
				{Slug: shippedPosts[4].Slug, Title: "Status page itself is healthy", Summary: "This page is updated from the operations desk and does not depend on the public API.", Body: "The status page is published separately from the public API.\n\nIf the API is degraded, this page remains the place to read the incident note."},
			},
		},
	}
}

func mergePosts(in []Post) []Post {
	out := defaultPosts()
	bySlug := map[string]Post{}
	for _, p := range in {
		bySlug[p.Slug] = p
	}
	for i, base := range out {
		got, ok := bySlug[base.Slug]
		if !ok {
			continue
		}
		if strings.TrimSpace(got.Title) != "" {
			out[i].Title = strings.TrimSpace(got.Title)
		}
		if strings.TrimSpace(got.Summary) != "" {
			out[i].Summary = strings.TrimSpace(got.Summary)
		}
		if strings.TrimSpace(got.Body) != "" {
			out[i].Body = strings.TrimSpace(got.Body)
		}
	}
	return out
}

func validatePosts(in []Post) ([]Post, error) {
	posts := mergePosts(in)
	for _, p := range posts {
		if err := checkText("文章标题", p.Title, 1, 140); err != nil {
			return nil, err
		}
		if err := checkText("文章摘要", p.Summary, 1, 400); err != nil {
			return nil, err
		}
		if err := checkText("文章正文", p.Body, 1, 4000); err != nil {
			return nil, err
		}
	}
	return posts, nil
}

func applyPosts(body string, posts []Post) string {
	for i, seed := range shippedPosts {
		if i >= len(posts) {
			break
		}
		p := posts[i]
		body = strings.ReplaceAll(body, seed.Title, html.EscapeString(p.Title))
		body = strings.ReplaceAll(body, seed.Summary, html.EscapeString(p.Summary))
		if p.Body != seed.Body && strings.Contains(body, seed.html) {
			body = strings.ReplaceAll(body, seed.html, paragraphs(p.Body))
		}
	}
	return body
}

func paragraphs(body string) string {
	parts := strings.Split(body, "\n")
	var b strings.Builder
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		b.WriteString("<p>")
		b.WriteString(html.EscapeString(part))
		b.WriteString("</p>\n")
	}
	return b.String()
}

// ApplyTemplate writes one built-in identity, keeping the current model settings and logo.
func ApplyTemplate(id string) (Profile, error) {
	var chosen *Template
	for _, t := range Templates() {
		if t.ID == id {
			cp := t
			chosen = &cp
			break
		}
	}
	if chosen == nil {
		return Profile{}, errString("没有这个站点模板")
	}
	cur := Current()
	next := cur
	next.SiteName = chosen.SiteName
	next.Tagline = chosen.Tagline
	next.Description = chosen.Description
	next.About = chosen.About
	next.Footer = chosen.Footer
	next.Author = chosen.Author
	next.Posts = chosen.Posts
	return Save(next)
}

type errString string

func (e errString) Error() string { return string(e) }
