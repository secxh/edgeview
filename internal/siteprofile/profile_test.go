package siteprofile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

func isolate(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("EDGEVIEW_STATE_DIR", dir)
	ResetCache()
	t.Cleanup(ResetCache)
}

func TestApplyBodyRewritesIdentity(t *testing.T) {
	isolate(t)
	in := Defaults()
	in.SiteName = "Northwind Notes"
	in.Tagline = "Platform journal"
	in.Description = "Notes from the platform group."
	in.About = "Northwind Notes records how the platform team ships."
	in.Footer = "Written by the platform group."
	in.LLMProvider = "ollama"
	in.LLMModel = "llama3.2:1b"
	in.LLMHost = DefaultHost
	if _, err := Save(in); err != nil {
		t.Fatal(err)
	}
	body := `<title>Ship It &#8211; CI/CD Field Notes</title><p class="site-description">CI/CD Field Notes</p><a>Ship It</a><meta content="Practical notes on continuous integration, delivery, and cloud infrastructure.">` + defaultLogoSVG
	_, got := ApplyHTTP("/", nil, body)
	for _, want := range []string{"Northwind Notes", "Platform journal", "Notes from the platform group."} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, got)
		}
	}
	if strings.Contains(got, "Ship It") || strings.Contains(got, "CI/CD Field Notes") {
		t.Fatalf("default identity still present: %s", got)
	}
}

func TestCustomLogoReplacesMarkAndFavicon(t *testing.T) {
	isolate(t)
	png := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 1, 2, 3}
	if _, err := SaveLogo(png); err != nil {
		t.Fatal(err)
	}
	_, page := ApplyHTTP("/", nil, defaultLogoSVG)
	if !strings.Contains(page, `<img src="/favicon.ico"`) || strings.Contains(page, defaultLogoSVG) {
		t.Fatalf("logo markup not replaced: %s", page)
	}
	headers, body := ApplyHTTP("/favicon.ico", []string{"Content-Type: image/svg+xml", "Cache-Control: public, max-age=31536000"}, "<svg></svg>")
	if body != string(png) {
		t.Fatalf("favicon body = %q", body)
	}
	joined := strings.Join(headers, "\n")
	if !strings.Contains(joined, "image/png") || !strings.Contains(joined, "no-cache") {
		t.Fatalf("headers = %v", headers)
	}
}

func TestSaveRejectsMarkupAndMetadataHost(t *testing.T) {
	isolate(t)
	bad := Defaults()
	bad.SiteName = "<script>"
	if _, err := Save(bad); err == nil {
		t.Fatal("expected markup to be rejected")
	}
	bad = Defaults()
	bad.LLMHost = "http://169.254.169.254/latest"
	if _, err := Save(bad); err == nil {
		t.Fatal("expected metadata host to be rejected")
	}
}

func TestApplyLLMUsesSavedModel(t *testing.T) {
	isolate(t)
	cfg := plugin.Config{LLMProvider: "ollama", LLMModel: "llama3.2:1b", Host: DefaultHost, Prompt: "blog called 'Ship It - CI/CD Field Notes'"}
	got := ApplyLLM(cfg)
	if got.LLMModel != "llama3.2:1b" {
		t.Fatalf("unsaved profile changed model: %+v", got)
	}
	in := Defaults()
	in.LLMModel = "qwen2.5:7b"
	in.LLMHost = "http://host.docker.internal:11434/api/chat"
	if _, err := Save(in); err != nil {
		t.Fatal(err)
	}
	got = ApplyLLM(cfg)
	if got.LLMModel != "qwen2.5:7b" || got.Host != in.LLMHost {
		t.Fatalf("saved model not applied: %+v", got)
	}
	if !strings.Contains(got.Prompt, "Ship It") {
		t.Fatalf("prompt lost site name: %s", got.Prompt)
	}
}

func TestLogoRejectsSVG(t *testing.T) {
	isolate(t)
	if _, err := SaveLogo([]byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`)); err == nil {
		t.Fatal("expected svg logo to be rejected")
	}
	if _, err := os.Stat(filepath.Join(Dir(), "site-logo")); !os.IsNotExist(err) {
		t.Fatal("rejected logo was written")
	}
}
