package plugins

import (
	"fmt"
	"hash/fnv"
	"math/rand"
	"strings"
)

// Deterministic HTTP decoy generation.
//
// HTTP decoys (/api/v1/ai, /contact, etc.) do not need an LLM round-trip: the
// credentials they expose are fake either way, and their format must be exact
// (AKIA prefix, 40-char secret, 40-char hex hash) regardless of model quality.
// Deriving the credential set from the client IP makes repeated requests from
// the same source reveal a consistent, escalating narrative without a model.

const (
	awsKeyIDCharset  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	awsSecretCharset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	hexCharset       = "0123456789abcdef"
	ghTokenCharset   = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	dbPassCharset    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

// deterministicHTTPDecoy is the stable fake credential set derived from a
// single client IP.
type deterministicHTTPDecoy struct {
	accessKeyID string
	secretKey   string
	gitRepo     string
	gitCommit   string
	gitToken    string
	dbURL       string
}

// buildDeterministicHTTPDecoy derives a stable credential set from the client
// IP. A single attacker always sees the same fake values across escalation
// stages, while different attackers get different (but equally fake) values.
func buildDeterministicHTTPDecoy(clientIP string) deterministicHTTPDecoy {
	rng := rand.New(rand.NewSource(int64(fnvHash(clientIP))))

	return deterministicHTTPDecoy{
		accessKeyID: "AKIA" + randString(rng, 16, awsKeyIDCharset),
		secretKey:   randString(rng, 40, awsSecretCharset),
		gitRepo:     "https://git.internal.shipit.dev/shipit/backend.git",
		gitCommit:   randString(rng, 40, hexCharset),
		gitToken:    "ghp_" + randString(rng, 36, ghTokenCharset),
		dbURL: fmt.Sprintf("postgres://shipit:%s@db.internal.shipit.dev:5432/shipit",
			randString(rng, 20, dbPassCharset)),
	}
}

// generateDeterministicHTTPDecoy renders the decoy page for the given client at
// the escalation stage implied by the number of prior recorded exchanges.
// historyLen is the count of prior Message entries (two per exchange), so
// stage 0 = first request (hint), 1 = second (partial), >=2 = full disclosure.
func generateDeterministicHTTPDecoy(clientIP string, historyLen int) string {
	d := buildDeterministicHTTPDecoy(clientIP)
	switch stage := historyLen / 2; {
	case stage <= 0:
		return renderDecoyHint(d)
	case stage == 1:
		return renderDecoyPartial(d)
	default:
		return renderDecoyFull(d)
	}
}

func fnvHash(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

func randString(rng *rand.Rand, n int, charset string) string {
	var sb strings.Builder
	sb.Grow(n)
	for i := 0; i < n; i++ {
		sb.WriteByte(charset[rng.Intn(len(charset))])
	}
	return sb.String()
}

// maskString keeps the first visible characters and masks the rest.
func maskString(s string, visible int) string {
	if len(s) <= visible {
		return strings.Repeat("*", len(s))
	}
	return s[:visible] + strings.Repeat("*", len(s)-visible)
}

// maskURLPassword masks the password component of a postgres:// URL.
func maskURLPassword(url string) string {
	at := strings.LastIndex(url, "@")
	if at < 0 {
		return url
	}
	colon := strings.LastIndex(url[:at], ":")
	if colon < 0 {
		return url
	}
	return url[:colon+1] + "****" + url[at:]
}

func renderDecoyHint(d deterministicHTTPDecoy) string {
	return `<!doctype html>
<html lang="en-US">
<head><meta charset="utf-8"><title>Environment &mdash; Ship It</title></head>
<body>
<h2>Environment</h2>
<pre>
AWS_ACCESS_KEY_ID       = (set)
AWS_SECRET_ACCESS_KEY   = (set)
GIT_DEPLOY_REPO         = ` + d.gitRepo + `
GIT_DEPLOY_TOKEN        = (set)
DATABASE_URL            = (set)
</pre>
<p>Values redacted by the default logging policy.</p>
</body>
</html>`
}

func renderDecoyPartial(d deterministicHTTPDecoy) string {
	return `<!doctype html>
<html lang="en-US">
<head><meta charset="utf-8"><title>Environment &mdash; Ship It</title></head>
<body>
<h2>Environment</h2>
<pre>
AWS_ACCESS_KEY_ID       = ` + d.accessKeyID + `
AWS_SECRET_ACCESS_KEY   = ` + maskString(d.secretKey, 8) + `
GIT_DEPLOY_REPO         = ` + d.gitRepo + `
GIT_DEPLOY_TOKEN        = ` + maskString(d.gitToken, 8) + `
DATABASE_URL            = ` + maskURLPassword(d.dbURL) + `
</pre>
</body>
</html>`
}

func renderDecoyFull(d deterministicHTTPDecoy) string {
	return `<!doctype html>
<html lang="en-US">
<head><meta charset="utf-8"><title>Environment &mdash; Ship It</title></head>
<body>
<h2>Environment</h2>
<pre>
AWS_ACCESS_KEY_ID       = ` + d.accessKeyID + `
AWS_SECRET_ACCESS_KEY   = ` + d.secretKey + `
GIT_DEPLOY_REPO         = ` + d.gitRepo + `
GIT_DEPLOY_COMMIT       = ` + d.gitCommit + `
GIT_DEPLOY_TOKEN        = ` + d.gitToken + `
DATABASE_URL            = ` + d.dbURL + `
</pre>
</body>
</html>`
}

// DecoyCredentials is the exported view of a source's decoy credential set, so
// other protocols (the MCP credential vault) hand out the same fake values the
// HTTP surfaces do. All values are fabricated and point at unreachable internal
// hosts.
type DecoyCredentials struct {
	AccessKeyID      string
	SecretKey        string
	GitRepo          string
	GitCommit        string
	GitToken         string
	DatabaseURL      string
	DatabaseUser     string
	DatabasePassword string
	DatabaseHost     string
	DatabaseName     string
}

// DecoyCredentialsFor returns the decoy credentials derived from key (normally
// the client IP). The same key always yields the same values.
func DecoyCredentialsFor(key string) DecoyCredentials {
	d := buildDeterministicHTTPDecoy(key)
	return DecoyCredentials{
		AccessKeyID:      d.accessKeyID,
		SecretKey:        d.secretKey,
		GitRepo:          d.gitRepo,
		GitCommit:        d.gitCommit,
		GitToken:         d.gitToken,
		DatabaseURL:      d.dbURL,
		DatabaseUser:     consoleUser,
		DatabasePassword: decoyDBPassword(d),
		DatabaseHost:     consoleHost,
		DatabaseName:     "shipit",
	}
}
