package plugins

import (
	"strings"
	"testing"
)

func TestBuildDeterministicHTTPDecoy_Format(t *testing.T) {
	d := buildDeterministicHTTPDecoy("10.0.0.1")

	if !strings.HasPrefix(d.accessKeyID, "AKIA") {
		t.Fatalf("access key id must start with AKIA, got %q", d.accessKeyID)
	}
	if len(d.accessKeyID) != 20 {
		t.Fatalf("access key id must be 20 chars, got %d (%q)", len(d.accessKeyID), d.accessKeyID)
	}
	if len(d.secretKey) != 40 {
		t.Fatalf("secret key must be 40 chars, got %d", len(d.secretKey))
	}
	if len(d.gitCommit) != 40 {
		t.Fatalf("git commit must be 40 chars, got %d", len(d.gitCommit))
	}
	if !strings.HasPrefix(d.gitToken, "ghp_") {
		t.Fatalf("git token must start with ghp_, got %q", d.gitToken)
	}
	if len(d.gitToken) != 40 {
		t.Fatalf("git token must be 40 chars, got %d", len(d.gitToken))
	}
	if !strings.Contains(d.dbURL, "@db.internal.shipit.dev") {
		t.Fatalf("db url must use internal host, got %q", d.dbURL)
	}
}

func TestBuildDeterministicHTTPDecoy_Deterministic(t *testing.T) {
	a := buildDeterministicHTTPDecoy("10.0.0.1")
	b := buildDeterministicHTTPDecoy("10.0.0.1")
	if a != b {
		t.Fatalf("same client IP must yield identical credentials: %+v vs %+v", a, b)
	}

	c := buildDeterministicHTTPDecoy("10.0.0.2")
	if a.accessKeyID == c.accessKeyID && a.secretKey == c.secretKey {
		t.Fatalf("different client IPs must yield different credentials")
	}
}

func TestGenerateDeterministicHTTPDecoy_Escalation(t *testing.T) {
	d := buildDeterministicHTTPDecoy("10.0.0.1")

	hint := generateDeterministicHTTPDecoy("10.0.0.1", 0)
	partial := generateDeterministicHTTPDecoy("10.0.0.1", 2)
	full := generateDeterministicHTTPDecoy("10.0.0.1", 4)

	if strings.Contains(hint, d.accessKeyID) {
		t.Fatalf("hint must not reveal the access key id: %s", hint)
	}

	if !strings.Contains(partial, d.accessKeyID) {
		t.Fatalf("partial must reveal access key id")
	}
	if !strings.Contains(partial, "****") {
		t.Fatalf("partial must mask the secret: %s", partial)
	}

	if !strings.Contains(full, d.accessKeyID) {
		t.Fatalf("full must reveal access key id")
	}
	if !strings.Contains(full, d.secretKey) {
		t.Fatalf("full must reveal the complete secret key")
	}
	if strings.Contains(full, "****") {
		t.Fatalf("full must not mask anything: %s", full)
	}
}
