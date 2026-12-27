package plugins

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProbeFiles_ServesPerSourceDecoys(t *testing.T) {
	ip := "203.0.113.50"
	d := buildDeterministicHTTPDecoy(ip)
	pf := &ProbeFiles{ClientIP: ip}

	get := func(p string) string {
		resp, ok := pf.Serve(p)
		require.True(t, ok, p)
		require.Equal(t, 200, resp.StatusCode, p)
		return resp.Body
	}

	for _, p := range []string{"/.env", "/.ENV", "/.env.production", "/.env.bak", "/.env~", "//.env"} {
		body := get(p)
		assert.Contains(t, body, d.accessKeyID, p)
		assert.Contains(t, body, d.dbURL, p)
	}

	for _, p := range []string{"/wp-config.php.bak", "/wp-config.php~", "/wp-config.old", "/wp-config.txt"} {
		assert.Contains(t, get(p), decoyDBPassword(d), p)
	}
	assert.Contains(t, get("/config.php.bak"), decoyDBPassword(d))

	cfg := get("/.git/config")
	assert.Contains(t, cfg, "[remote \"origin\"]")
	assert.Contains(t, cfg, "deploy:"+d.gitToken+"@git.internal.shipit.dev")
	assert.Equal(t, "ref: refs/heads/main\n", get("/.git/HEAD"))
	assert.Contains(t, get("/.git/logs/HEAD"), d.gitCommit)
	assert.Contains(t, get("/.git/packed-refs"), d.gitCommit)

	creds := get("/.aws/credentials")
	assert.Contains(t, creds, "aws_access_key_id = "+d.accessKeyID)
	assert.Contains(t, creds, "aws_secret_access_key = "+d.secretKey)

	// Same file through the exec portal's fake shell shows the same secrets.
	assert.Equal(t, fakeDotEnv(d), get("/.env"))
}

func TestProbeFiles_DifferentSourcesGetDifferentSecrets(t *testing.T) {
	a, _ := (&ProbeFiles{ClientIP: "203.0.113.51"}).Serve("/.env")
	b, _ := (&ProbeFiles{ClientIP: "203.0.113.52"}).Serve("/.env")
	assert.NotEqual(t, a.Body, b.Body)
}

func TestProbeFiles_GitDirIsForbiddenAndUnknownIsNotServed(t *testing.T) {
	pf := &ProbeFiles{ClientIP: "203.0.113.53"}
	for _, p := range []string{"/.git", "/.git/"} {
		resp, ok := pf.Serve(p)
		require.True(t, ok)
		assert.Equal(t, 403, resp.StatusCode)
	}
	for _, p := range []string{"/.git/index", "/.env.example.txt", "/wp-config.php", "/.aws/other", "/index.php"} {
		_, ok := pf.Serve(p)
		assert.False(t, ok, p)
	}
}

func TestProbeFiles_AdapterAndNoIPFallback(t *testing.T) {
	var p ContextHTTPPlugin = probeFilesPlugin{}
	assert.Equal(t, ProbeFilesPluginName, p.Metadata().Name)

	resp, sigs := p.HandleHTTPContext(httptest.NewRequest("GET", "/.env", nil), HTTPContext{ClientIP: "203.0.113.54"})
	assert.Equal(t, 200, resp.StatusCode)
	assert.Empty(t, sigs)
	assert.True(t, strings.Contains(resp.Body, "AKIA"))

	resp, _ = p.HandleHTTPContext(httptest.NewRequest("GET", "/nothing", nil), HTTPContext{})
	assert.Equal(t, 404, resp.StatusCode)
}
