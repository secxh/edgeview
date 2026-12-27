package plugins

import (
	"fmt"
	"hash/fnv"
	"math/rand"
	"strings"
	"time"
)

// Virtual "shipit" PostgreSQL database behind the fake Adminer console. Every
// row is generated on demand from a seed derived from (table, row index), so the
// data is stable, costs nothing to store and is effectively unbounded in depth.
// Only the secret-bearing rows depend on the visitor: they carry that source's
// own decoy credentials, the same ones /api/v1/ai and /internal/exec reveal.

type consoleColumn struct {
	name string
	typ  string
}

type consoleTable struct {
	name string
	rows int
	cols []consoleColumn
	row  func(d deterministicHTTPDecoy, rng *rand.Rand, i int) []string
}

const consoleDB = "shipit"

// consoleDatabases are the databases the console lists; all share the schema.
var consoleDatabases = []string{"postgres", "shipit", "shipit_staging"}

var consoleBase = time.Date(2025, 1, 6, 8, 0, 0, 0, time.UTC)

func ts(rng *rand.Rand, spanDays int) string {
	return consoleBase.Add(time.Duration(rng.Int63n(int64(spanDays)*24*3600)) * time.Second).Format("2006-01-02 15:04:05")
}

func rowRNG(table string, i int) *rand.Rand {
	h := fnv.New64a()
	fmt.Fprintf(h, "%s/%d", table, i)
	return rand.New(rand.NewSource(int64(h.Sum64())))
}

const bcryptCharset = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

var (
	firstNames = []string{"alex", "sam", "priya", "marco", "lena", "omar", "hana", "diego", "yuki", "nora", "ravi", "ines", "theo", "mei", "karl"}
	lastNames  = []string{"chen", "ortiz", "novak", "silva", "park", "khan", "weber", "rossi", "ito", "frost", "patel", "moreau", "berg", "lopez", "cole"}
	mailHosts  = []string{"gmail.com", "outlook.com", "proton.me", "fastmail.com", "icloud.com", "hey.com"}
	services   = []string{"api-gateway", "billing", "auth", "web", "worker", "notifier", "search", "mailer"}
	envs       = []string{"production", "staging", "production", "production"}
	statuses   = []string{"success", "success", "success", "success", "failed", "rolled_back"}
	actions    = []string{"login", "deploy", "token.issue", "config.update", "secret.read", "user.invite", "backup.run"}
)

func personEmail(rng *rand.Rand) string {
	return fmt.Sprintf("%s.%s%d@%s", firstNames[rng.Intn(len(firstNames))], lastNames[rng.Intn(len(lastNames))], rng.Intn(90)+10, mailHosts[rng.Intn(len(mailHosts))])
}

func fakeAWSPair(rng *rand.Rand) (string, string) {
	return "AKIA" + randString(rng, 16, awsKeyIDCharset), randString(rng, 40, awsSecretCharset)
}

var consoleTables = []consoleTable{
	{
		name: "users", rows: 38,
		cols: []consoleColumn{{"id", "integer"}, {"email", "text"}, {"name", "text"}, {"password_hash", "text"}, {"role", "text"}, {"api_token", "text"}, {"last_login", "timestamp"}},
		row: func(d deterministicHTTPDecoy, rng *rand.Rand, i int) []string {
			if i == 0 {
				return []string{"1", "jordan@shipit.dev", "Jordan Lee", "$2y$10$" + randString(rng, 53, bcryptCharset), "admin", "usr_" + randString(rng, 32, ghTokenCharset), ts(rng, 300)}
			}
			role := "editor"
			if i%9 == 0 {
				role = "admin"
			}
			fn, ln := firstNames[rng.Intn(len(firstNames))], lastNames[rng.Intn(len(lastNames))]
			return []string{fmt.Sprint(i + 1), fmt.Sprintf("%s.%s@shipit.dev", fn, ln), strings.Title(fn) + " " + strings.Title(ln), "$2y$10$" + randString(rng, 53, bcryptCharset), role, "usr_" + randString(rng, 32, ghTokenCharset), ts(rng, 300)}
		},
	},
	{
		name: "subscribers", rows: 1840,
		cols: []consoleColumn{{"id", "integer"}, {"email", "text"}, {"confirmed", "boolean"}, {"created_at", "timestamp"}},
		row: func(_ deterministicHTTPDecoy, rng *rand.Rand, i int) []string {
			conf := "true"
			if rng.Intn(7) == 0 {
				conf = "false"
			}
			return []string{fmt.Sprint(i + 1), personEmail(rng), conf, ts(rng, 360)}
		},
	},
	{
		name: "api_keys", rows: 6,
		cols: []consoleColumn{{"id", "integer"}, {"service", "text"}, {"key_id", "text"}, {"secret", "text"}, {"created_at", "timestamp"}},
		row: func(d deterministicHTTPDecoy, rng *rand.Rand, i int) []string {
			names := []string{"aws-deploy", "s3-backups", "ses-mailer", "cloudfront", "ecr-push", "sns-alerts"}
			id, secret := fakeAWSPair(rng)
			if i == 0 {
				id, secret = d.accessKeyID, d.secretKey
			}
			return []string{fmt.Sprint(i + 1), names[i%len(names)], id, secret, ts(rng, 200)}
		},
	},
	{
		name: "deploy_tokens", rows: 4,
		cols: []consoleColumn{{"id", "integer"}, {"name", "text"}, {"token", "text"}, {"scope", "text"}, {"expires_at", "timestamp"}},
		row: func(d deterministicHTTPDecoy, rng *rand.Rand, i int) []string {
			names := []string{"gitlab-ci", "argo-sync", "release-bot", "hotfix"}
			tok := "ghp_" + randString(rng, 36, ghTokenCharset)
			if i == 0 {
				tok = d.gitToken
			}
			return []string{fmt.Sprint(i + 1), names[i%len(names)], tok, "repo,workflow", ts(rng, 400)}
		},
	},
	{
		name: "deployments", rows: 5200,
		cols: []consoleColumn{{"id", "integer"}, {"service", "text"}, {"git_sha", "text"}, {"env", "text"}, {"status", "text"}, {"started_at", "timestamp"}},
		row: func(_ deterministicHTTPDecoy, rng *rand.Rand, i int) []string {
			return []string{fmt.Sprint(i + 1), services[rng.Intn(len(services))], randString(rng, 40, hexCharset), envs[rng.Intn(len(envs))], statuses[rng.Intn(len(statuses))], ts(rng, 360)}
		},
	},
	{
		name: "audit_log", rows: 12000,
		cols: []consoleColumn{{"id", "integer"}, {"actor", "text"}, {"action", "text"}, {"target", "text"}, {"ip", "inet"}, {"created_at", "timestamp"}},
		row: func(_ deterministicHTTPDecoy, rng *rand.Rand, i int) []string {
			return []string{fmt.Sprint(i + 1), firstNames[rng.Intn(len(firstNames))] + "@shipit.dev", actions[rng.Intn(len(actions))], services[rng.Intn(len(services))],
				fmt.Sprintf("10.20.%d.%d", rng.Intn(8), rng.Intn(250)+2), ts(rng, 360)}
		},
	},
}

func findConsoleTable(name string) (consoleTable, bool) {
	name = strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(name, `"`, ""), "public."))
	for _, t := range consoleTables {
		if t.name == name {
			return t, true
		}
	}
	return consoleTable{}, false
}

// rowsAt returns up to n rows of t starting at index start.
func (t consoleTable) rowsAt(d deterministicHTTPDecoy, start, n int) [][]string {
	var out [][]string
	for i := start; i < start+n && i < t.rows; i++ {
		out = append(out, t.row(d, rowRNG(t.name, i), i))
	}
	return out
}
