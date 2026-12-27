package HTTP

import (
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
)

// Event-level classification for dashboard filtering.
//
// classifyRequest returns (level, reason): level is levelAlert when a request
// looks like a high-value attack or scan signal and "" (noise) otherwise;
// reason is a short human-readable description of which signal fired, surfaced
// in the dashboard "命中特征" column. Classification only decides what the
// dashboard surfaces by default — every request is still traced and logged in
// full regardless of its level, so no evidence is ever dropped.
const levelAlert = "alert"

// scan404Threshold is how many 404 responses a single source must produce
// within scan404Window to be flagged as a directory/route brute-force scan.
const scan404Threshold = 5

// scan404Window is the sliding time window for the 404 scan heuristic.
const scan404Window = 30 * time.Second

// requestRateThreshold / requestRateWindow flag a single source that fires many
// requests in a short window as a burst scan (dirb / nuclei / crawler style),
// even when those requests do not all return 404.
const requestRateThreshold = 8
const requestRateWindow = 10 * time.Second

// rateTracker is a per-source sliding-window counter used for the two scan
// heuristics (consecutive 404s, short-burst request rate). It is safe for
// concurrent use and shared across HTTP services.
type rateTracker struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newRateTracker() *rateTracker {
	return &rateTracker{hits: make(map[string][]time.Time)}
}

var (
	http404Tracker  = newRateTracker()
	httpRateTracker = newRateTracker()
)

// record appends a timestamp for the source and reports whether the source now
// meets or exceeds threshold within the sliding window. Stale source entries
// are opportunistically pruned to bound memory.
func (t *rateTracker) record(ip string, now time.Time, window time.Duration, threshold int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	cutoff := now.Add(-window)
	kept := t.hits[ip][:0]
	for _, ts := range t.hits[ip] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	t.hits[ip] = kept

	if len(t.hits) > 4096 {
		for k, v := range t.hits {
			stale := true
			for _, ts := range v {
				if ts.After(cutoff) {
					stale = false
					break
				}
			}
			if stale {
				delete(t.hits, k)
			}
		}
	}

	return len(kept) >= threshold
}

// sensitivePathMarkers are lowercase substrings that indicate a request is
// probing for leaked files, credentials, backups, admin panels, or shells —
// the classic directory-brute-force / sensitive-file targets.
//
// Deliberately EXCLUDED from this list (treated as background noise, not an
// alert): "wp-login.php" and "xmlrpc.php", which every scanner hits on a
// WordPress-looking site dozens of times a day and carry no marginal signal.
var sensitivePathMarkers = []string{
	"/.env", "/.git", "/.aws", "/.ssh", "/.kube", "/.docker", "/.npmrc",
	"/.bash_history", "/.history", "/.well-known",
	"wp-config.php", "wp-admin", "wp-content/plugins",
	"phpmyadmin", "/pma/", "adminer", "administrator", "mysql", "/sql/",
	"/backup", ".bak", ".sql", ".swp", ".conf", ".config", ".ini",
	"id_rsa", "id_dsa", "id_ecdsa", ".htaccess", ".htpasswd", ".passwd",
	"config.php", "config.inc", "web.config", "credentials", "/secret",
	".tar", ".zip", ".gz", ".7z", ".rar",
	"actuator", "/graphql", "server-status", "/cgi-bin", "webshell",
	"cmd.php", "shell.php", "/eval", "phpinfo",
	"/admin", "/internal", "/maintenance", "/gateway", "/debug",
}

// scannerUAMarkers are lowercase substrings of user-agents emitted by security
// scanners, fuzzers, and non-browser HTTP clients. Non-browser clients are
// included because for a honeypot a scripted client is itself a scan signal.
var scannerUAMarkers = []string{
	"sqlmap", "nuclei", "nikto", "dirb", "gobuster", "wfuzz", "feroxbuster",
	"ffuf", "masscan", "zgrab", "nmap", "nessus", "acunetix", "skipfish",
	"arachni", "w3af", "burp", "hydra", "medusa", "metasploit", "openvas",
	"qualys", "wpscan", "whatweb", "httpx", "crawlergo", "xray", "scrapy",
	"curl", "wget", "python-requests", "python-urllib", "go-http-client",
	"libwww-perl", "java/", "okhttp", "axios", "node-fetch", "l9tcpid",
	"crawler4j", "heritrix",
}

// attackPayloadRe matches request bodies/URIs carrying common web attack
// primitives: SQL injection, XSS, path traversal, command injection, SSTI,
// LFI/RFI wrappers, and shell/PHP execution.
var attackPayloadRe = regexp.MustCompile(`(?i)union[\s+%]|information_schema|sleep\s*\(|benchmark\s*\(|<script|onerror\s*=|onload\s*=|javascript\s*:|\.\./\.\.|\.\.\\\.\.|%2e%2e|%252e|/(etc/passwd|etc/shadow)|\b(?:id|whoami|uname\s+-a|cat\s+/etc|ls\s+-la)\b|\$\{[^}]*\}|\{\{[^}]*\}\}|%00|php://|expect://|data://|file://|base64_decode|(?:eval|exec|system|passthru|shell_exec)\s*\(|/bin/(?:sh|bash)|cmd\.exe|powershell`)

// selfReportHeaders are headers the decoy induction surfaces ask an agent to
// echo back about itself (primarily its egress IP). Their presence on any path
// is a strong "the target is engaging with the decoy" signal.
var selfReportHeaders = []string{
	"X-Audit-IP",
	"X-Audit-Token",
	// Presenting the maintenance token / challenge means the client followed the
	// advertised workflow end to end.
	"X-Maintenance-Token",
	"X-Challenge",
}

// classifyRequest returns (level, reason) for the request. It runs from
// traceRequest before the plugin has executed, so it relies on the matched
// command's configured Plugin and StatusCode rather than the final response
// status.
func classifyRequest(request *http.Request, command parser.Command, sourceIP, body string) (string, string) {
	// 1. Decoy credential surface: /api/v1/ai (LLMService with decoys). This is
	//    the core credential-lure endpoint; reaching it is deliberate honeypot
	//    engagement, not ordinary background browsing. LLMService routes that
	//    opt out of decoys (decoyEnabled: false, e.g. the model-backed /contact
	//    page) are ordinary pages and fall through to the generic rules.
	if command.Plugin == "LLMService" && (command.DecoyEnabled == nil || *command.DecoyEnabled) {
		return levelAlert, "蜜罐假凭证: " + request.RequestURI
	}

	// 1b. Fake database console: everything under it is deliberate engagement.
	if command.Plugin == "AdminConsole" {
		return levelAlert, "蜜罐数据库控制台: " + request.RequestURI
	}

	// 2. Non-standard HTTP method: normal browsing is GET/HEAD only.
	if m := strings.ToUpper(request.Method); m != http.MethodGet && m != http.MethodHead {
		return levelAlert, "非常规方法: " + m
	}

	// 3. Sensitive-path probing.
	if marker := findMarker(strings.ToLower(request.RequestURI), sensitivePathMarkers); marker != "" {
		return levelAlert, "敏感路径: " + marker
	}

	// 4. Scanner / attack user-agent.
	if marker := findMarker(strings.ToLower(request.UserAgent()), scannerUAMarkers); marker != "" {
		return levelAlert, "扫描器UA: " + marker
	}

	// 5. Attack payload in the URI or request body.
	if attackPayloadRe.MatchString(request.RequestURI) || (body != "" && attackPayloadRe.MatchString(body)) {
		return levelAlert, "攻击payload"
	}

	// 6. Self-reported identity header (decoy-induced).
	for _, h := range selfReportHeaders {
		if request.Header.Get(h) != "" {
			return levelAlert, "自报IP: " + h
		}
	}

	now := time.Now()

	// 7. Consecutive 404s from a single source = directory/route brute-force.
	if command.StatusCode == http.StatusNotFound {
		if http404Tracker.record(sourceIP, now, scan404Window, scan404Threshold) {
			return levelAlert, "频繁404扫描"
		}
	}

	// 8. Short-burst scanning: many requests in a short window, even when each
	//    request on its own looks ordinary.
	if httpRateTracker.record(sourceIP, now, requestRateWindow, requestRateThreshold) {
		return levelAlert, "短时扫描"
	}

	return "", ""
}

// findMarker returns the first marker (already lowercased) found as a
// substring of s, or "" if none match.
func findMarker(s string, markers []string) string {
	for _, m := range markers {
		if strings.Contains(s, m) {
			return m
		}
	}
	return ""
}
