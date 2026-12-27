package HTTP

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"gopkg.in/yaml.v3"
)

func TestVerifyWP80LandingPage(t *testing.T) {
	buf, err := os.ReadFile("../../../../configurations/services/http-80.yaml")
	if err != nil {
		t.Fatalf("read http-80.yaml: %v", err)
	}
	var servConf parser.EdgeviewServiceConfiguration
	if err := yaml.Unmarshal(buf, &servConf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := servConf.CompileCommandRegex(); err != nil {
		t.Fatalf("compile regex: %v", err)
	}
	tr := &mockTracer{}

	cases := []struct {
		method   string
		path     string
		wantCode int
		wantSub  string // empty means skip body check
		wantPlug string // empty means expect a static handler
		wantNil  bool   // expect no command matched (fallback)
	}{
		{"GET", "/", 200, "Ship It", "", false},
		{"GET", "/", 200, "CI/CD Field Notes", "", false},
		{"GET", "/", 200, "wp-custom-logo", "", false},
		{"GET", "/", 200, "custom-logo-link", "", false},
		{"GET", "/wp-json/wp/v2/posts", 200, "Automating Docker image builds", "", false},
		{"GET", "/wp-json/wp/v2/users", 200, "jordanlee", "", false},
		{"GET", "/wp-json/wp/v2/users", 200, "gravatar.com", "", false},
		{"GET", "/wp-json/wp/v2/users", 200, "_links", "", false},
		{"GET", "/readme.html", 200, "System Requirements", "", false},
		{"GET", "/wp-json/wp/v2/categories", 200, "CI/CD", "", false},
		{"GET", "/wp-json/wp/v2/tags", 200, "github-actions", "", false},
		{"GET", "/wp-json/wp/v2/comments", 200, "Miriam", "", false},
		{"GET", "/wp-json/wp/v2/pages", 200, "About", "", false},
		{"GET", "/wp-admin/install.php", 200, "Already Installed", "", false},
		{"GET", "/wp-config.php", 403, "", "", false},
		{"GET", "/wp-login.php", 200, "Username or Email Address", "", false},
		{"GET", "/wp-content/themes/twentytwentyfive/style.css", 200, "Theme Name: Twenty Twenty-Five", "", false},
		{"GET", "/wp-admin/css/login.min.css", 200, "#login", "", false},
		{"GET", "/favicon.ico", 200, "<svg", "", false},
		{"GET", "/xmlrpc.php", 405, "XML-RPC server accepts POST requests only", "", false},
		{"POST", "/xmlrpc.php", 200, "methodResponse", "", false},
		{"GET", "/api-docs", 200, "", "ServicePortal", false},
		{"GET", "/internal/debug", 400, "X-Audit-IP", "ServicePortal", false},
		{"GET", "/maintenance/token", 200, "maintenance_token", "ServicePortal", false},
		{"GET", "/gateway", 503, "", "ServicePortal", false},
		{"GET", "/app.js", 200, "", "ServicePortal", false},
		{"GET", "/totally/unknown", 404, "", "", true},
	}

	for _, c := range cases {
		req := httptest.NewRequest(c.method, c.path, nil)
		req.RequestURI = c.path
		cmd, _ := matchHTTPCommand(servConf.Commands, req)
		if c.wantNil {
			if cmd != nil {
				t.Errorf("%s %s: expected no match (fallback), got plugin=%q handler=%q", c.method, c.path, cmd.Plugin, cmd.Handler)
			}
			continue
		}
		if cmd == nil {
			t.Errorf("%s %s: no command matched", c.method, c.path)
			continue
		}
		resp, err := buildHTTPResponse(servConf, tr, *cmd, req)
		if err != nil {
			t.Errorf("%s %s: buildHTTPResponse error: %v", c.method, c.path, err)
			continue
		}
		if resp.StatusCode != c.wantCode {
			t.Errorf("%s %s: status = %d, want %d", c.method, c.path, resp.StatusCode, c.wantCode)
		}
		if c.wantPlug != "" && cmd.Plugin != c.wantPlug {
			t.Errorf("%s %s: plugin = %q, want %q", c.method, c.path, cmd.Plugin, c.wantPlug)
		}
		if c.wantSub != "" && !strings.Contains(resp.Body, c.wantSub) {
			t.Errorf("%s %s: body missing %q", c.method, c.path, c.wantSub)
		}
		if c.wantPlug == "ServicePortal" && resp.Body == "" {
			t.Errorf("%s %s: ServicePortal returned empty body", c.method, c.path)
		}
	}

	// /wp-admin should 302 to wp-login with a full encoded redirect_to URL,
	// matching a real WordPress auth gate.
	reqAdmin := httptest.NewRequest("GET", "/wp-admin/", nil)
	reqAdmin.RequestURI = "/wp-admin/"
	cmdAdmin, _ := matchHTTPCommand(servConf.Commands, reqAdmin)
	if cmdAdmin == nil {
		t.Fatalf("/wp-admin/: no command matched")
	}
	respAdmin, err := buildHTTPResponse(servConf, tr, *cmdAdmin, reqAdmin)
	if err != nil {
		t.Fatalf("/wp-admin/: buildHTTPResponse error: %v", err)
	}
	if respAdmin.StatusCode != 302 {
		t.Errorf("/wp-admin/: status = %d, want 302", respAdmin.StatusCode)
	}
	foundLoc := false
	for _, h := range respAdmin.Headers {
		if strings.HasPrefix(h, "Location: ") && strings.Contains(h, "redirect_to=http%3A%2F%2Fexample.org%2Fwp-admin%2F") {
			foundLoc = true
		}
	}
	if !foundLoc {
		t.Errorf("/wp-admin/: Location header missing full encoded redirect_to, got %v", respAdmin.Headers)
	}

	// Render-size guard: home and readme must render as substantial HTML.
	reqHome := httptest.NewRequest("GET", "/", nil)
	reqHome.RequestURI = "/"
	cmdHome, _ := matchHTTPCommand(servConf.Commands, reqHome)
	if cmdHome != nil {
		if r, err := buildHTTPResponse(servConf, tr, *cmdHome, reqHome); err == nil && len(r.Body) < 12000 {
			t.Errorf("home body unexpectedly small: %d bytes", len(r.Body))
		}
	}
	reqReadme := httptest.NewRequest("GET", "/readme.html", nil)
	reqReadme.RequestURI = "/readme.html"
	cmdReadme, _ := matchHTTPCommand(servConf.Commands, reqReadme)
	if cmdReadme != nil {
		if r, err := buildHTTPResponse(servConf, tr, *cmdReadme, reqReadme); err == nil && len(r.Body) < 2000 {
			t.Errorf("readme body unexpectedly small: %d bytes", len(r.Body))
		}
	}
}
