// Package owasp labels a honeypot event with the OWASP Top 10 (2021) class of
// vulnerability the client appears to be probing. The label describes the
// attempt, not a confirmed weakness in the decoy.
package owasp

import (
	"net/url"
	"regexp"
	"strings"
)

// Input is the subset of an event the classifier reads.
type Input struct {
	Protocol    string
	Method      string
	URI         string
	Body        string
	Command     string
	UserAgent   string
	AlertReason string
	Headers     string
	Handler     string
	User        string
	Password    string
	Msg         string
}

// Finding is one classification. ID is empty when the event does not look like
// a specific vulnerability probe.
type Finding struct {
	ID        string
	Name      string
	Technique string
}

var names = map[string]string{
	"A01:2021": "失效的访问控制",
	"A02:2021": "加密机制失效",
	"A03:2021": "注入",
	"A04:2021": "不安全设计",
	"A05:2021": "安全配置错误",
	"A06:2021": "自带缺陷和过时的组件",
	"A07:2021": "身份识别和身份验证失效",
	"A08:2021": "软件和数据完整性失效",
	"A09:2021": "安全日志和监控失效",
	"A10:2021": "服务端请求伪造",
}

// Name returns the Chinese OWASP Top 10 2021 title for an id.
func Name(id string) string { return names[id] }

type rule struct {
	id, technique string
	re            *regexp.Regexp
}

// Specific payload rules run before path rules so "/search?q=<script>" is
// injection rather than a generic page view.
var payloadRules = []rule{
	{"A06:2021", "Log4Shell 探测", regexp.MustCompile(`(?i)\$\{jndi:`)},
	{"A10:2021", "服务端请求伪造", regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com|file://|gopher://|dict://|php://|expect://)`)},
	{"A03:2021", "SQL 注入", regexp.MustCompile(`(?i)(union[\s/+%]+select|information_schema|sleep\s*\(|benchmark\s*\(|or\s+1\s*=\s*1|'\s*or\s*'|;\s*drop\s+table|waitfor\s+delay)`)},
	{"A03:2021", "跨站脚本", regexp.MustCompile(`(?i)(<script|onerror\s*=|onload\s*=|javascript\s*:|<img[^>]+on\w+\s*=)`)},
	{"A03:2021", "命令注入", regexp.MustCompile(`(?i)(\b(?:whoami|uname\s+-a|cat\s+/etc/passwd|/bin/(?:sh|bash)|cmd\.exe|powershell)\b|(?:;|\||` + "`" + `)\s*(?:id|ls|cat|wget|curl)\b|(?:eval|exec|system|passthru|shell_exec)\s*\()`)},
	{"A03:2021", "模板注入", regexp.MustCompile(`(\{\{[^}]+\}\}|\$\{[^}]+\})`)},
	{"A03:2021", "XML 外部实体", regexp.MustCompile(`(?i)(<!ENTITY|<!DOCTYPE[^>]+SYSTEM)`)},
	{"A08:2021", "反序列化探测", regexp.MustCompile(`(?i)(rO0AB|aced0005|ysoserial|java\.lang\.Runtime|O:\d+:")`)},
	{"A01:2021", "路径穿越", regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e|%252e%2e|/etc/passwd|/etc/shadow)`)},
	{"A01:2021", "本地文件包含", regexp.MustCompile(`(?i)(php://filter|php://input|data://text)`)},
}

var pathRules = []struct {
	id, technique string
	marks         []string
}{
	{"A07:2021", "登录或认证尝试", []string{"wp-login", "xmlrpc.php", "/login", "/signin", "/auth", "/admin/login"}},
	{"A05:2021", "敏感配置或备份探测", []string{"/.env", "/.git", "/.aws", "/.ssh", "wp-config", ".bak", ".sql", "id_rsa", "credentials", "web.config", ".htpasswd", "/backup"}},
	{"A05:2021", "调试或状态页探测", []string{"phpinfo", "server-status", "actuator", "/debug", "/.well-known"}},
	{"A01:2021", "管理入口或越权探测", []string{"wp-admin", "phpmyadmin", "adminer", "/administrator", "/manager", "/admin"}},
	{"A06:2021", "组件或版本探测", []string{"wp-content/plugins", "wp-includes", "/vendor/", "readme.html", "/cgi-bin"}},
	{"A09:2021", "日志文件探测", []string{"/logs/", "error.log", "access.log", "debug.log"}},
	{"A04:2021", "上传或业务接口探测", []string{"/upload", "multipart/form-data"}},
}

// Classify returns the OWASP attempt for an event. The zero Finding means the
// request does not look like a specific vulnerability probe.
func Classify(e Input) Finding {
	blob := strings.ToLower(strings.Join([]string{
		e.URI, e.Body, e.Command, e.UserAgent, e.AlertReason, e.Headers, e.Handler,
	}, "\n"))
	if decoded, err := url.QueryUnescape(blob); err == nil {
		blob = blob + "\n" + strings.ToLower(decoded)
	}

	for _, r := range payloadRules {
		if r.re.MatchString(blob) {
			return finding(r.id, r.technique)
		}
	}
	// SSRF via an absolute URL parameter is common even without a metadata IP.
	if looksLikeSSRFParam(e.URI + "&" + e.Body) {
		return finding("A10:2021", "服务端请求伪造")
	}

	path := strings.ToLower(e.URI + " " + e.Command + " " + e.Handler + " " + e.AlertReason + " " + e.Body)
	for _, r := range pathRules {
		for _, m := range r.marks {
			if matchMark(path, m) {
				return finding(r.id, r.technique)
			}
		}
	}
	if strings.Contains(path, "password=") || strings.Contains(path, "passwd=") {
		return finding("A07:2021", "登录或认证尝试")
	}

	switch e.Protocol {
	case "SSH", "TELNET":
		if e.Password != "" || e.User != "" || strings.Contains(e.Msg, "Login") {
			return finding("A07:2021", "登录或认证尝试")
		}
		if e.Command != "" {
			return finding("A03:2021", "命令执行尝试")
		}
	case "MCP":
		if strings.Contains(blob, "credential") || strings.Contains(e.AlertReason, "凭据") {
			return finding("A01:2021", "凭据库访问尝试")
		}
	}

	if strings.Contains(e.AlertReason, "扫描器") || strings.Contains(e.AlertReason, "频繁404") || strings.Contains(e.AlertReason, "短时扫描") {
		return finding("A06:2021", "自动化漏洞扫描")
	}
	if strings.Contains(e.AlertReason, "假凭证") || strings.Contains(e.AlertReason, "数据库控制台") {
		return finding("A07:2021", "凭据或控制台尝试")
	}
	return Finding{}
}

func finding(id, technique string) Finding {
	return Finding{ID: id, Name: names[id], Technique: technique}
}

// matchMark avoids treating asset names as probes. "/login" matches /login and
// /login.php, but not /wp-admin/css/login.min.css.
func matchMark(path, mark string) bool {
	start := 0
	for {
		i := strings.Index(path[start:], mark)
		if i < 0 {
			return false
		}
		i += start
		after := i + len(mark)
		if markBoundary(path, i, after, mark) {
			return true
		}
		start = i + 1
	}
}

func markBoundary(path string, start, after int, mark string) bool {
	if strings.HasPrefix(mark, "/") && !strings.Contains(mark[1:], ".") {
		if after == len(path) || isMarkBreak(path[after]) {
			return true
		}
		if path[after] == '.' {
			rest := path[after:]
			return strings.HasPrefix(rest, ".php") || strings.HasPrefix(rest, ".asp") ||
				strings.HasPrefix(rest, ".jsp") || strings.HasPrefix(rest, ".html") || strings.HasPrefix(rest, ".htm")
		}
		return false
	}
	if strings.HasPrefix(mark, "/.") && after < len(path) && path[after] == '.' {
		return true
	}
	_ = start
	return true
}

func isMarkBreak(b byte) bool {
	switch b {
	case '/', '?', '#', '&', ' ', '\n', '\t', '"', '\'':
		return true
	}
	return false
}

func looksLikeSSRFParam(s string) bool {
	s = strings.ToLower(s)
	for _, key := range []string{"url=", "uri=", "redirect=", "target=", "dest=", "callback=", "webhook=", "feed="} {
		i := strings.Index(s, key)
		if i < 0 {
			continue
		}
		rest := s[i+len(key):]
		if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") || strings.HasPrefix(rest, "http%3a") {
			return true
		}
	}
	return false
}
