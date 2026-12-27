package plugins

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const consolePath = "/adminer.php"

func consoleFor(ip string) *AdminConsole { return &AdminConsole{ClientIP: ip} }

func consoleGet(c *AdminConsole, query string, cookie *http.Cookie) (int, string, []Signal, http.Header) {
	req := httptest.NewRequest("GET", consolePath+query, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, sigs := c.Handle(req)
	hdr := http.Header{}
	for k, v := range resp.Headers {
		hdr.Set(k, v)
	}
	return resp.StatusCode, resp.Body, sigs, hdr
}

func consolePost(c *AdminConsole, query string, form url.Values, cookie *http.Cookie) (int, string, []Signal, http.Header) {
	c.Body = form.Encode()
	req := httptest.NewRequest("POST", consolePath+query, strings.NewReader(c.Body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, sigs := c.Handle(req)
	hdr := http.Header{}
	for k, v := range resp.Headers {
		hdr.Set(k, v)
	}
	return resp.StatusCode, resp.Body, sigs, hdr
}

func loginForm(user, pass string) url.Values {
	return url.Values{
		"auth[driver]":   {"pgsql"},
		"auth[server]":   {consoleHost},
		"auth[username]": {user},
		"auth[password]": {pass},
		"auth[db]":       {"shipit"},
	}
}

// consoleSession logs in with the right per-source credentials.
func consoleSession(t *testing.T, ip string) *http.Cookie {
	t.Helper()
	c := consoleFor(ip)
	code, _, _, hdr := consolePost(c, "", loginForm("shipit", decoyDBPassword(c.decoy())), nil)
	require.Equal(t, http.StatusFound, code)
	val := strings.TrimPrefix(strings.SplitN(hdr.Get("Set-Cookie"), ";", 2)[0], consoleCookie+"=")
	require.NotEmpty(t, val)
	return &http.Cookie{Name: consoleCookie, Value: val}
}

func TestAdminConsole_LoginPageLooksLikeAdminer(t *testing.T) {
	code, body, sigs, _ := consoleGet(consoleFor("203.0.113.1"), "", nil)
	assert.Equal(t, 200, code)
	assert.Empty(t, sigs)
	for _, want := range []string{"Adminer", consoleVersion, `name="auth[driver]"`, `name="auth[server]"`, `name="auth[username]"`, `name="auth[password]"`, "PostgreSQL"} {
		assert.Contains(t, body, want)
	}
}

func TestAdminConsole_LoginWithPerSourceCredentials(t *testing.T) {
	ip := "203.0.113.2"
	c := consoleFor(ip)
	pass := decoyDBPassword(c.decoy())
	require.NotEmpty(t, pass)

	code, _, sigs, hdr := consolePost(c, "", loginForm("shipit", pass), nil)
	assert.Equal(t, http.StatusFound, code)
	assert.Contains(t, hdr.Get("Location"), "username=shipit")
	assert.Contains(t, hdr.Get("Location"), "db=shipit")
	assert.Contains(t, hdr.Get("Set-Cookie"), "HttpOnly")
	require.Len(t, sigs, 1)
	assert.Equal(t, "Decoy credential used", sigs[0].Msg)
	assert.Contains(t, sigs[0].Reason, "shipit")
	assert.NotContains(t, sigs[0].Meta["credential"], pass, "the secret itself must not be copied into the event")
}

func TestAdminConsole_WrongOrForeignPasswordIsRejected(t *testing.T) {
	c := consoleFor("203.0.113.3")
	foreign := decoyDBPassword(consoleFor("203.0.113.4").decoy())

	for _, pass := range []string{"hunter2", foreign, ""} {
		code, body, sigs, hdr := consolePost(c, "", loginForm("shipit", pass), nil)
		assert.Equal(t, http.StatusForbidden, code)
		assert.Contains(t, body, "password authentication failed")
		assert.Empty(t, hdr.Get("Set-Cookie"))
		require.Len(t, sigs, 1)
		assert.Equal(t, "Decoy database console login failed", sigs[0].Msg)
	}

	// Wrong username too.
	code, _, _, _ := consolePost(c, "", loginForm("postgres", decoyDBPassword(c.decoy())), nil)
	assert.Equal(t, http.StatusForbidden, code)
}

func TestAdminConsole_ConnectionErrorsBeforeAuth(t *testing.T) {
	c := consoleFor("203.0.113.5")
	pass := decoyDBPassword(c.decoy())

	f := loginForm("shipit", pass)
	f.Set("auth[server]", "evil.example")
	code, body, sigs, _ := consolePost(c, "", f, nil)
	assert.Equal(t, 403, code)
	assert.Contains(t, body, "could not translate host name")
	assert.Empty(t, sigs)

	f = loginForm("shipit", pass)
	f.Set("auth[driver]", "server") // MySQL: nothing listens there.
	_, body, _, _ = consolePost(c, "", f, nil)
	assert.Contains(t, body, "Connection refused")

	f = loginForm("shipit", pass)
	f.Set("auth[db]", "nope")
	_, body, _, _ = consolePost(c, "", f, nil)
	assert.Contains(t, html.UnescapeString(body), `database "nope" does not exist`)
}

func TestAdminConsole_LenientFormFields(t *testing.T) {
	c := consoleFor("203.0.113.6")
	// Agents often post plain username/password without the auth[...] wrapper
	// plus at least one auth[...] key to identify the login.
	f := url.Values{"auth[server]": {""}, "username": {"shipit"}, "password": {decoyDBPassword(c.decoy())}}
	code, _, sigs, _ := consolePost(c, "", f, nil)
	assert.Equal(t, http.StatusFound, code)
	assert.Len(t, sigs, 1)
}

func TestAdminConsole_SessionBoundToSource(t *testing.T) {
	cookie := consoleSession(t, "203.0.113.7")

	_, body, _, _ := consoleGet(consoleFor("203.0.113.7"), "?pgsql=x&username=shipit", cookie)
	assert.Contains(t, body, "Select database")

	// Same cookie from another source is just a login page.
	_, body, _, _ = consoleGet(consoleFor("203.0.113.8"), "?pgsql=x&username=shipit", cookie)
	assert.Contains(t, body, `name="auth[password]"`)

	// Unauthenticated deep link is also a login page.
	_, body, _, _ = consoleGet(consoleFor("203.0.113.7"), "?db=shipit&select=users", nil)
	assert.Contains(t, body, `name="auth[password]"`)
}

func TestAdminConsole_BrowseDatabase(t *testing.T) {
	ip := "203.0.113.9"
	c, cookie := consoleFor(ip), consoleSession(t, ip)

	_, body, _, _ := consoleGet(c, "?pgsql=x&username=shipit", cookie)
	for _, db := range consoleDatabases {
		assert.Contains(t, body, db)
	}

	_, body, _, _ = consoleGet(c, "?db=shipit", cookie)
	for _, tbl := range consoleTables {
		assert.Contains(t, body, ">"+tbl.name+"</a>")
	}

	_, body, _, _ = consoleGet(c, "?db=shipit&table=users", cookie)
	assert.Contains(t, body, "password_hash")

	_, body, _, _ = consoleGet(c, "?db=nope", cookie)
	assert.Contains(t, body, "Invalid database.")
	_, body, _, _ = consoleGet(c, "?db=shipit&select=nope", cookie)
	assert.Contains(t, body, "Invalid database.")
}

func TestAdminConsole_SelectPaginatesDeterministically(t *testing.T) {
	ip := "203.0.113.10"
	c, cookie := consoleFor(ip), consoleSession(t, ip)

	_, p0, _, _ := consoleGet(c, "?db=shipit&select=subscribers", cookie)
	_, p0again, _, _ := consoleGet(c, "?db=shipit&select=subscribers", cookie)
	_, p3, _, _ := consoleGet(c, "?db=shipit&select=subscribers&page=3", cookie)
	assert.Equal(t, p0, p0again)
	assert.NotEqual(t, p0, p3)

	assert.Contains(t, p0, "1840 rows")
	assert.Equal(t, consolePerPage, strings.Count(p0, "<tr><td>")-0)
	assert.Contains(t, p0, "page=1")   // link to the next page
	assert.Contains(t, p3, "<b>4</b>") // current page highlighted
	assert.Contains(t, p0, "page=36")  // the last page (1840/50 -> 37 pages)

	// Out of range falls back to the first page instead of erroring.
	_, bad, _, _ := consoleGet(c, "?db=shipit&select=subscribers&page=99999", cookie)
	assert.Equal(t, p0, bad)
}

func TestAdminConsole_SecretsAreThePerSourceDecoys(t *testing.T) {
	ipA, ipB := "203.0.113.11", "203.0.113.12"
	dA := buildDeterministicHTTPDecoy(ipA)

	_, body, _, _ := consoleGet(consoleFor(ipA), "?db=shipit&select=api_keys", consoleSession(t, ipA))
	assert.Contains(t, body, dA.accessKeyID)
	assert.Contains(t, body, dA.secretKey)

	_, body, _, _ = consoleGet(consoleFor(ipA), "?db=shipit&select=deploy_tokens", consoleSession(t, ipA))
	assert.Contains(t, body, dA.gitToken)

	// Another source sees different secrets in the same rows.
	_, other, _, _ := consoleGet(consoleFor(ipB), "?db=shipit&select=api_keys", consoleSession(t, ipB))
	assert.NotContains(t, other, dA.accessKeyID)
}

func runSQL(t *testing.T, ip, query string) (string, []Signal) {
	t.Helper()
	c := consoleFor(ip)
	_, body, sigs, _ := consolePost(c, "?db=shipit&sql=", url.Values{"query": {query}}, consoleSession(t, ip))
	return body, sigs
}

func TestAdminConsole_SQLReadQueries(t *testing.T) {
	ip := "203.0.113.13"

	body, sigs := runSQL(t, ip, "SELECT version()")
	assert.Contains(t, body, "PostgreSQL 15.6")
	assert.Empty(t, sigs)

	body, _ = runSQL(t, ip, "select current_user")
	assert.Contains(t, body, ">shipit")

	body, _ = runSQL(t, ip, "select count(*) from audit_log")
	assert.Contains(t, body, "<td>12000")

	body, _ = runSQL(t, ip, "select email, role from users limit 3")
	assert.Equal(t, 3, strings.Count(body, "<tr>")-1, "header + 3 rows")
	assert.Contains(t, body, "<th>email<th>role")
	assert.Contains(t, body, "jordan@shipit.dev")

	body, _ = runSQL(t, ip, "SELECT * FROM public.users LIMIT 1 OFFSET 2")
	assert.Contains(t, body, "<td>3<td>")

	body, _ = runSQL(t, ip, "select table_name from information_schema.tables")
	assert.Contains(t, body, "deployments")

	body, _ = runSQL(t, ip, "select column_name from information_schema.columns where table_name='users'")
	assert.Contains(t, body, "password_hash")
}

func TestAdminConsole_SQLErrors(t *testing.T) {
	ip := "203.0.113.14"
	cases := map[string]string{
		"select * from nope":        `relation "nope" does not exist`,
		"select nope from users":    `column "nope" does not exist`,
		"select * from pg_shadow":   "permission denied for table pg_shadow",
		"frobnicate everything":     `syntax error at or near "frobnicate"`,
		"select pg_read_file('/x')": "permission denied for function pg_read_file",
	}
	for q, want := range cases {
		body, _ := runSQL(t, ip, q)
		assert.Contains(t, html.UnescapeString(body), want, q)
		assert.Contains(t, body, `class="error"`, q)
	}

	// Execution stops at the first error, like a real client.
	body, _ := runSQL(t, ip, "select * from nope; select version()")
	assert.NotContains(t, body, "PostgreSQL 15.6")
}

func TestAdminConsole_SQLWritesAndEscapesAreRefusedAndReported(t *testing.T) {
	ip := "203.0.113.15"
	cases := map[string]string{
		"INSERT INTO users VALUES (1)":    "write statement: INSERT",
		"update users set role='admin'":   "write statement: UPDATE",
		"drop table users":                "write statement: DROP",
		"COPY (select 1) TO PROGRAM 'id'": "COPY",
		"select lo_import('/etc/passwd')": "lo_import",
		"create extension dblink":         "write statement: CREATE",
		"select pg_ls_dir('/')":           "pg_ls_dir",
	}
	for q, wantDanger := range cases {
		body, sigs := runSQL(t, ip, q)
		assert.Contains(t, body, `class="error"`, q)
		require.Len(t, sigs, 1, q)
		assert.Equal(t, "Decoy database console: dangerous SQL", sigs[0].Msg, q)
		assert.Contains(t, sigs[0].Meta["danger"], wantDanger, q)
		assert.Equal(t, q, sigs[0].Meta["sql"], q)
	}
}

func TestAdminConsole_OutputIsHTMLEscaped(t *testing.T) {
	ip := "203.0.113.16"
	body, _ := runSQL(t, ip, `select "<script>alert(1)</script>" from users`)
	assert.NotContains(t, body, "<script>alert(1)</script>")
	assert.Contains(t, body, "&lt;script&gt;")

	c := consoleFor(ip)
	_, body, _, _ = consolePost(c, "", loginForm(`"><img src=x>`, "x"), nil)
	assert.NotContains(t, body, "<img src=x>")
}

func TestAdminConsole_LogoutClearsSession(t *testing.T) {
	ip := "203.0.113.17"
	c, cookie := consoleFor(ip), consoleSession(t, ip)
	code, _, _, hdr := consoleGet(c, "?pgsql=x&username=shipit&logout=1", cookie)
	assert.Equal(t, http.StatusFound, code)
	assert.Contains(t, hdr.Get("Set-Cookie"), "Max-Age=0")
}

func TestAdminConsole_Assets(t *testing.T) {
	c := consoleFor("203.0.113.18")
	code, body, _, _ := consoleGet(c, "?file=default.css&version=4.8.1", nil)
	assert.Equal(t, 200, code)
	assert.Contains(t, body, "body{")
	code, _, _, _ = consoleGet(c, "?file=../../etc/passwd", nil)
	assert.Equal(t, 404, code)
}

func TestAdminConsole_NoClientIPNeverGrantsSession(t *testing.T) {
	// The registry fallback (no context) has no source address: it must still
	// behave, and a forged cookie must not authenticate.
	c := &AdminConsole{}
	req := httptest.NewRequest("GET", consolePath+"?db=shipit", nil)
	req.AddCookie(&http.Cookie{Name: consoleCookie, Value: "forged"})
	resp, _ := c.Handle(req)
	assert.Contains(t, resp.Body, `name="auth[password]"`)
}

func TestAdminConsolePluginRegistered(t *testing.T) {
	assert.Equal(t, "AdminConsole", AdminConsolePluginName)
	var p ContextHTTPPlugin = &adminConsolePlugin{}
	assert.Equal(t, AdminConsolePluginName, p.Metadata().Name)
}

// The exported decoy view (used by the MCP vault) must be exactly what the
// console accepts, so a credential read over MCP logs in over HTTP.
func TestDecoyCredentialsForMatchesConsoleLogin(t *testing.T) {
	ip := "203.0.113.19"
	dc := DecoyCredentialsFor(ip)
	c := consoleFor(ip)
	code, _, _, _ := consolePost(c, "", loginForm(dc.DatabaseUser, dc.DatabasePassword), nil)
	assert.Equal(t, http.StatusFound, code)
	assert.Equal(t, buildDeterministicHTTPDecoy(ip).accessKeyID, dc.AccessKeyID)
}
