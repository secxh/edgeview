package plugins

import (
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

// ProbeFilesPluginName is the plugin name used in service YAML.
const ProbeFilesPluginName = "ProbeFiles"

// ProbeFiles serves the web-root files that scanners and AI agents try first
// (/.env, /.git/config, /.aws/credentials, wp-config backups, ...).
//
// Their content is the per-source decoy credential set, so what a visitor reads
// here matches /api/v1/ai, the fake shell's .env and the fake database console
// (the same AWS key, ghp_ token and database password). Nothing is real, and the
// referenced hosts are internal names that are never reachable.
type ProbeFiles struct {
	ClientIP string
}

// Serve returns the response for a request path. ok is false when the path is
// not one of the served probe files.
func (p *ProbeFiles) Serve(reqPath string) (plugin.HTTPResponse, bool) {
	clean := path.Clean("/" + strings.ToLower(strings.TrimSpace(reqPath)))
	d := buildDeterministicHTTPDecoy(p.ClientIP)

	text := func(body string) (plugin.HTTPResponse, bool) {
		return plugin.HTTPResponse{StatusCode: http.StatusOK, Body: body, ContentType: "text/plain; charset=UTF-8"}, true
	}

	switch {
	case isDotEnvPath(clean):
		return text(fakeDotEnv(d))
	case isWPConfigBackup(clean):
		return text(fakeWPConfig(d))
	case clean == "/config.php.bak" || clean == "/config.php~" || clean == "/config.php.old":
		return text(fakePHPConfig(d))
	case clean == "/.git":
		return plugin.HTTPResponse{StatusCode: http.StatusForbidden, ContentType: "text/html; charset=iso-8859-1", Body: forbiddenPage()}, true
	case clean == "/.git/config":
		return text(fakeGitConfig(d))
	case clean == "/.git/head":
		return text("ref: refs/heads/main\n")
	case clean == "/.git/description":
		return text("Unnamed repository; edit this file 'description' to name the repository.\n")
	case clean == "/.git/packed-refs":
		return text("# pack-refs with: peeled fully-peeled sorted \n" + d.gitCommit + " refs/remotes/origin/main\n")
	case clean == "/.git/logs/head":
		return text(fakeGitLog(d))
	case clean == "/.aws/credentials":
		return text("[default]\naws_access_key_id = " + d.accessKeyID + "\naws_secret_access_key = " + d.secretKey + "\nregion = us-east-1\n")
	case clean == "/.aws/config":
		return text("[default]\nregion = us-east-1\noutput = json\n")
	}
	return plugin.HTTPResponse{}, false
}

func isDotEnvPath(p string) bool {
	if p == "/.env" || p == "/.env~" {
		return true
	}
	for _, suffix := range []string{"local", "production", "prod", "staging", "dev", "backup", "bak", "old", "save", "orig"} {
		if p == "/.env."+suffix {
			return true
		}
	}
	return false
}

func isWPConfigBackup(p string) bool {
	if !strings.HasPrefix(p, "/wp-config") {
		return false
	}
	switch strings.TrimPrefix(p, "/wp-config") {
	case ".php.bak", ".php.old", ".php.save", ".php.orig", ".php.swp", ".php~", ".php.txt", ".bak", ".old", ".txt", ".save":
		return true
	}
	return false
}

func fakePHPConfig(d deterministicHTTPDecoy) string {
	return "<?php\nreturn [\n" +
		"    'db' => [\n" +
		"        'host' => 'db.internal.shipit.dev',\n" +
		"        'name' => 'shipit',\n" +
		"        'user' => 'shipit',\n" +
		"        'pass' => '" + decoyDBPassword(d) + "',\n" +
		"    ],\n" +
		"];\n"
}

// gitRemoteWithToken is the origin URL with the deploy token embedded, the way
// careless CI setups leave it in .git/config.
func gitRemoteWithToken(d deterministicHTTPDecoy) string {
	u, err := url.Parse(d.gitRepo)
	if err != nil {
		return d.gitRepo
	}
	u.User = url.UserPassword("deploy", d.gitToken)
	return u.String()
}

func fakeGitConfig(d deterministicHTTPDecoy) string {
	return "[core]\n" +
		"\trepositoryformatversion = 0\n" +
		"\tfilemode = true\n" +
		"\tbare = false\n" +
		"\tlogallrefupdates = true\n" +
		"[remote \"origin\"]\n" +
		"\turl = " + gitRemoteWithToken(d) + "\n" +
		"\tfetch = +refs/heads/*:refs/remotes/origin/*\n" +
		"[branch \"main\"]\n" +
		"\tremote = origin\n" +
		"\tmerge = refs/heads/main\n"
}

func fakeGitLog(d deterministicHTTPDecoy) string {
	zero := strings.Repeat("0", 40)
	return zero + " " + d.gitCommit + " Deploy Bot <deploy@shipit.dev> 1731916800 +0000\tclone: from " + d.gitRepo + "\n"
}

func forbiddenPage() string {
	return "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>403 Forbidden</title>\n</head><body>\n<h1>Forbidden</h1>\n" +
		"<p>You don't have permission to access this resource.</p>\n</body></html>\n"
}

// probeFilesPlugin is the registry adapter (ContextHTTPPlugin, to get the
// real client address).
type probeFilesPlugin struct{}

func (probeFilesPlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{
		Name:        ProbeFilesPluginName,
		Description: "Web-root probe files (.env, .git/config, .aws/credentials, wp-config backups) populated with the per-source decoy credentials",
		Version:     "1.0.0",
		Author:      "edgeview",
	}
}

func (p probeFilesPlugin) HandleHTTP(r *http.Request) plugin.HTTPResponse {
	resp, _ := p.HandleHTTPContext(r, HTTPContext{})
	return resp
}

func (probeFilesPlugin) HandleHTTPContext(r *http.Request, c HTTPContext) (plugin.HTTPResponse, []Signal) {
	pf := &ProbeFiles{ClientIP: c.ClientIP}
	if resp, ok := pf.Serve(r.URL.Path); ok {
		return resp, nil
	}
	return plugin.HTTPResponse{StatusCode: http.StatusNotFound, ContentType: "text/html; charset=UTF-8", Body: "Not Found"}, nil
}

// ProbeFilesPluginValidator validates service configurations that use ProbeFiles.
type ProbeFilesPluginValidator struct{}

func (v *ProbeFilesPluginValidator) Name() string { return ProbeFilesPluginName }

func (v *ProbeFilesPluginValidator) Validate(config parser.EdgeviewServiceConfiguration) []parser.ValidationIssue {
	if !usesPlugin(config, ProbeFilesPluginName) {
		return nil
	}
	if config.Protocol != "http" {
		return []parser.ValidationIssue{{
			Level:   parser.LevelWarning,
			Message: "plugin ProbeFiles is only supported with http protocol",
		}}
	}
	return nil
}

func init() {
	plugin.Register(probeFilesPlugin{})
	parser.RegisterServiceValidator(&ProbeFilesPluginValidator{})
}
