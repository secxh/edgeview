package plugins

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

// AdminConsolePluginName is the registry identifier for the AdminConsole plugin.
const AdminConsolePluginName = "AdminConsole"

// AdminConsole is a fake Adminer 4.8.1 web console for a PostgreSQL database.
//
// It exists to give leaked database credentials somewhere to be used. The
// DATABASE_URL an agent finds in /api/v1/ai, /internal/exec or the maze points at
// an internal host the Internet cannot reach, so the credentials are otherwise a
// dead end. Here they work: a source that logs in with the per-source decoy
// password gets a believable database to explore (paginated tables, a read-only
// SQL box), which keeps an agent paging and querying while every step is traced.
//
// Strictly passive: no real database or network connection exists. Rows are
// generated, SQL is pattern-matched and read-only, and anything that tries to
// write or reach the host is refused and reported as a Signal.
type AdminConsole struct {
	ClientIP      string
	Body          string
	ServerName    string
	ServerVersion string
}

const (
	consoleHost    = "db.internal.shipit.dev"
	consoleUser    = "shipit"
	consoleCookie  = "adminer_sid"
	consoleVersion = "4.8.1"
	consolePerPage = 50
)

func esc(s string) string { return html.EscapeString(s) }

// sessionValue is the per-source session cookie value: stateless, so no
// server-side session table can be exhausted, and bound to the source address.
func (c *AdminConsole) sessionValue() string {
	m := hmac.New(sha256.New, portalSecret)
	m.Write([]byte("adminer-session\x00" + c.ClientIP))
	return hex.EncodeToString(m.Sum(nil))[:32]
}

func (c *AdminConsole) authed(r *http.Request) bool {
	ck, err := r.Cookie(consoleCookie)
	if err != nil {
		return false
	}
	return hmac.Equal([]byte(ck.Value), []byte(c.sessionValue()))
}

func (c *AdminConsole) decoy() deterministicHTTPDecoy {
	return buildDeterministicHTTPDecoy(c.ClientIP)
}

// Handle serves one console request.
func (c *AdminConsole) Handle(r *http.Request) (plugin.HTTPResponse, []Signal) {
	q := r.URL.Query()

	if q.Get("file") != "" {
		return c.asset(q.Get("file")), nil
	}
	if q.Has("logout") {
		return c.redirect(consoleBasePath(r), consoleCookie+"=; Path=/; Max-Age=0; HttpOnly"), nil
	}

	form := url.Values{}
	if r.Method == http.MethodPost {
		form, _ = url.ParseQuery(c.Body)
		if form.Has("auth[username]") || form.Has("auth[password]") || form.Has("auth[server]") {
			return c.login(form)
		}
	}

	if !c.authed(r) {
		return c.page(http.StatusOK, "Login", "", c.loginForm("")), nil
	}

	db := q.Get("db")
	switch {
	case q.Has("sql"):
		return c.sqlPage(q, form)
	case q.Get("select") != "":
		return c.selectPage(q), nil
	case q.Get("table") != "":
		return c.structurePage(q), nil
	case db != "":
		return c.tablesPage(db), nil
	default:
		return c.databasesPage(""), nil
	}
}

// consoleBasePath returns the console's own path so redirects stay inside it.
func consoleBasePath(r *http.Request) string {
	p := path.Clean(r.URL.Path)
	if p == "." || p == "" {
		return "/adminer.php"
	}
	return p
}

func (c *AdminConsole) redirect(location, cookie string) plugin.HTTPResponse {
	hdr := map[string]string{"Location": location}
	if cookie != "" {
		hdr["Set-Cookie"] = cookie
	}
	return plugin.HTTPResponse{StatusCode: http.StatusFound, Headers: hdr, ContentType: "text/html; charset=utf-8"}
}

// ---- login -----------------------------------------------------------------

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func serverIsKnown(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "localhost", "127.0.0.1", consoleHost, consoleHost + ":5432", "localhost:5432", "127.0.0.1:5432":
		return true
	}
	return false
}

func (c *AdminConsole) login(form url.Values) (plugin.HTTPResponse, []Signal) {
	driver := strings.ToLower(form.Get("auth[driver]"))
	server := strings.TrimSpace(form.Get("auth[server]"))
	user := firstNonEmpty(form.Get("auth[username]"), form.Get("username"))
	pass := firstNonEmpty(form.Get("auth[password]"), form.Get("password"))
	dbName := strings.TrimSpace(form.Get("auth[db]"))

	fail := func(msg string, signal bool) (plugin.HTTPResponse, []Signal) {
		var sig []Signal
		if signal {
			sig = []Signal{{
				Msg:    "Decoy database console login failed",
				Reason: "假数据库控制台登录失败: " + user,
				Meta:   map[string]string{"console_user": user, "console_server": server, "console_driver": driver},
			}}
		}
		return c.page(http.StatusForbidden, "Login", "", c.loginForm(msg)), sig
	}

	if driver != "" && driver != "pgsql" {
		return fail("SQLSTATE[HY000] [2002] Connection refused", false)
	}
	if !serverIsKnown(server) {
		return fail(fmt.Sprintf(`could not translate host name "%s" to address: Name or service not known`, server), false)
	}
	if dbName != "" && !contains(consoleDatabases, dbName) {
		return fail(fmt.Sprintf(`FATAL:  database "%s" does not exist`, dbName), false)
	}

	want := decoyDBPassword(c.decoy())
	if user != consoleUser || want == "" || !hmac.Equal([]byte(pass), []byte(want)) {
		return fail(fmt.Sprintf(`FATAL:  password authentication failed for user "%s"`, user), true)
	}

	loc := "?pgsql=" + url.QueryEscape(consoleHost) + "&username=" + consoleUser
	if dbName != "" {
		loc += "&db=" + url.QueryEscape(dbName)
	}
	resp := c.redirect(loc, consoleCookie+"="+c.sessionValue()+"; Path=/; HttpOnly")
	return resp, []Signal{{
		Msg:    "Decoy credential used",
		Reason: "泄露凭据登录假数据库控制台: " + consoleUser,
		Meta:   map[string]string{"console_user": user, "console_server": consoleHost, "credential": "postgres DATABASE_URL"},
	}}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (c *AdminConsole) loginForm(errMsg string) string {
	var b strings.Builder
	if errMsg != "" {
		b.WriteString(`<p class="error">` + esc(errMsg) + "</p>\n")
	}
	b.WriteString(`<form action="" method="post">
<table class="layout">
<tr><th>System<td><select name="auth[driver]"><option value="server" selected>MySQL / MariaDB<option value="sqlite">SQLite 3<option value="pgsql">PostgreSQL<option value="oracle">Oracle (beta)<option value="mssql">MS SQL (beta)</select>
<tr><th>Server<td><input name="auth[server]" value="" title="hostname[:port]" placeholder="localhost" autocapitalize="off">
<tr><th>Username<td><input name="auth[username]" id="username" value="" autocomplete="username" autocapitalize="off">
<tr><th>Password<td><input type="password" name="auth[password]" autocomplete="current-password">
<tr><th>Database<td><input name="auth[db]" value="" autocapitalize="off">
</table>
<p><input type="submit" value="Login">
<label><input type="checkbox" name="auth[permanent]" value="1">Permanent login</label>
</form>
`)
	return b.String()
}

// ---- layout ----------------------------------------------------------------

func baseLink() string {
	return "?pgsql=" + url.QueryEscape(consoleHost) + "&amp;username=" + consoleUser
}

func link(extra ...string) string {
	s := baseLink()
	for i := 0; i+1 < len(extra); i += 2 {
		s += "&amp;" + extra[i] + "=" + url.QueryEscape(extra[i+1])
	}
	return s
}

func crumbs(db, tail string) string {
	b := `<a href="?pgsql=` + url.QueryEscape(consoleHost) + `">PostgreSQL</a> » <a href="` + baseLink() + `">` + esc(consoleHost) + `</a>`
	if db != "" {
		b += ` » <a href="` + link("db", db) + `">` + esc(db) + `</a>`
	}
	if tail != "" {
		b += " » " + tail
	}
	return b
}

func (c *AdminConsole) page(status int, title, breadcrumb, content string) (resp plugin.HTTPResponse) {
	authed := breadcrumb != ""
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>
<html lang="en" dir="ltr">
<meta charset="utf-8">
<title>` + esc(title) + ` - Adminer</title>
<link rel="stylesheet" type="text/css" href="?file=default.css&amp;version=` + consoleVersion + `">
<meta name="robots" content="noindex">
<body class="ltr nojs">
<div id="help" class="jush-pgsql jsonly hidden"></div>
`)
	if authed {
		b.WriteString(`<div id="content">
<p id="breadcrumb">` + breadcrumb + `</p>
`)
	} else {
		b.WriteString(`<div id="content">
<h1><a href="https://www.adminer.org/" target="_blank" rel="noreferrer noopener" id="h1">Adminer</a> <span class="version">` + consoleVersion + `</span></h1>
<h2>Login</h2>
`)
	}
	b.WriteString(content)
	b.WriteString("</div>\n")
	if authed {
		b.WriteString(`<div id="menu">
<h1><a href="https://www.adminer.org/" target="_blank" rel="noreferrer noopener" id="h1">Adminer</a> <span class="version">` + consoleVersion + `</span></h1>
<p class="logout"><a href="?pgsql=` + url.QueryEscape(consoleHost) + `&amp;username=` + consoleUser + `&amp;logout=1">Logout</a></p>
<p class="links"><a href="` + link("sql", "") + `">SQL command</a></p>
</div>
`)
	}
	b.WriteString("</body>\n</html>\n")

	return plugin.HTTPResponse{
		StatusCode:  status,
		Body:        b.String(),
		ContentType: "text/html; charset=utf-8",
		Headers: map[string]string{
			"X-Frame-Options": "deny",
			"Referrer-Policy": "origin-when-cross-origin",
		},
	}
}

func (c *AdminConsole) asset(name string) plugin.HTTPResponse {
	if !strings.HasSuffix(name, ".css") {
		return plugin.HTTPResponse{StatusCode: http.StatusNotFound, Body: "", ContentType: "text/plain; charset=utf-8"}
	}
	return plugin.HTTPResponse{
		StatusCode:  http.StatusOK,
		ContentType: "text/css; charset=utf-8",
		Headers:     map[string]string{"Cache-Control": "max-age=31536000"},
		Body: `body{font:90%/1.25 Verdana,Arial,Helvetica,sans-serif;color:#000;background:#fff;margin:0}
a{color:#00c}h1{font-size:150%;margin:0;padding:.8em 1em;border-bottom:1px solid #999;background:#eee}
h2{font-size:150%;margin:0 0 20px -18px;padding:.8em 1em;border-bottom:1px solid #000;color:#32404e;background:#ddeef7}
#content{margin:2em 0 0 21em;padding:10px 20px 20px 0}#menu{position:absolute;margin:10px 0 0;top:2em;left:0;width:19em}
table{border:0;border-collapse:collapse}td,th{border:1px solid #999;padding:.2em .3em;vertical-align:top}th{background:#eee}
.error{color:red;background:#fee;padding:.5em}.message{color:green;background:#efe;padding:.5em}code{background:#eee}
`,
	}
}

// ---- pages -----------------------------------------------------------------

func (c *AdminConsole) databasesPage(msg string) plugin.HTTPResponse {
	var b strings.Builder
	if msg != "" {
		b.WriteString(`<p class="error">` + esc(msg) + "</p>\n")
	}
	b.WriteString("<h2>Select database</h2>\n<table class=\"nowrap\">\n<thead><tr><th>Database<th>Collation<th>Tables</thead>\n")
	for _, name := range consoleDatabases {
		tables := "?"
		if name != "postgres" {
			tables = strconv.Itoa(len(consoleTables))
		}
		b.WriteString(`<tr><td><a href="` + link("db", name) + `">` + esc(name) + `</a><td>en_US.UTF-8<td align="right">` + tables + "\n")
	}
	b.WriteString("</table>\n")
	return c.page(http.StatusOK, "Select database", crumbs("", ""), b.String())
}

func (c *AdminConsole) tablesPage(db string) plugin.HTTPResponse {
	if !contains(consoleDatabases, db) {
		return c.databasesPage("Invalid database.")
	}
	var b strings.Builder
	b.WriteString("<h2>Database: " + esc(db) + "</h2>\n")
	b.WriteString("<h3>Tables and views</h3>\n<table class=\"nowrap\">\n<thead><tr><th>Table<th>Engine<th>Rows</thead>\n")
	for _, t := range consoleTables {
		b.WriteString(`<tr><td><a href="` + link("db", db, "select", t.name) + `">select</a> <a href="` + link("db", db, "table", t.name) + `">` + esc(t.name) +
			`</a><td>Table<td align="right">~` + strconv.Itoa(t.rows) + "\n")
	}
	b.WriteString("</table>\n")
	return c.page(http.StatusOK, "Database: "+db, crumbs(db, ""), b.String())
}

func (c *AdminConsole) structurePage(q url.Values) plugin.HTTPResponse {
	db, name := q.Get("db"), q.Get("table")
	t, ok := findConsoleTable(name)
	if !contains(consoleDatabases, db) || !ok {
		return c.databasesPage("Invalid database.")
	}
	var b strings.Builder
	b.WriteString("<h2>Table: " + esc(t.name) + "</h2>\n<table class=\"nowrap\">\n<thead><tr><th>Column<th>Type<th>Nullable</thead>\n")
	for _, col := range t.cols {
		null := "NO"
		if col.name != "id" && col.typ != "boolean" {
			null = "YES"
		}
		b.WriteString("<tr><td>" + esc(col.name) + "<td>" + esc(col.typ) + "<td>" + null + "\n")
	}
	b.WriteString("</table>\n")
	b.WriteString(`<p class="links"><a href="` + link("db", db, "select", t.name) + `">Select data</a></p>` + "\n")
	return c.page(http.StatusOK, "Table: "+t.name, crumbs(db, "Table: "+esc(t.name)), b.String())
}

func (c *AdminConsole) selectPage(q url.Values) plugin.HTTPResponse {
	db, name := q.Get("db"), q.Get("select")
	t, ok := findConsoleTable(name)
	if !contains(consoleDatabases, db) || !ok {
		return c.databasesPage("Invalid database.")
	}
	pageNo, _ := strconv.Atoi(q.Get("page"))
	pages := (t.rows + consolePerPage - 1) / consolePerPage
	if pageNo < 0 || pageNo >= pages {
		pageNo = 0
	}

	var b strings.Builder
	b.WriteString("<h2>Select: " + esc(t.name) + "</h2>\n")
	b.WriteString(resultTable(colNames(t), t.rowsAt(c.decoy(), pageNo*consolePerPage, consolePerPage)))
	b.WriteString(`<p class="links">Page `)
	for _, p := range pageList(pageNo, pages) {
		if p < 0 {
			b.WriteString("... ")
			continue
		}
		label := strconv.Itoa(p + 1)
		if p == pageNo {
			b.WriteString("<b>" + label + "</b> ")
		} else {
			b.WriteString(`<a href="` + link("db", db, "select", t.name, "page", strconv.Itoa(p)) + `">` + label + "</a> ")
		}
	}
	b.WriteString("</p>\n<p>" + strconv.Itoa(t.rows) + " rows</p>\n")
	return c.page(http.StatusOK, "Select: "+t.name, crumbs(db, "Select: "+esc(t.name)), b.String())
}

// pageList returns the page numbers to link: the first ten, the current page's
// neighbours and the last page, with -1 marking a gap.
func pageList(cur, total int) []int {
	var out []int
	last := -2
	for p := 0; p < total; p++ {
		if p < 10 || p == total-1 || (p >= cur-2 && p <= cur+2) {
			if last >= 0 && p-last > 1 {
				out = append(out, -1)
			}
			out = append(out, p)
			last = p
		}
	}
	return out
}

func colNames(t consoleTable) []string {
	out := make([]string, len(t.cols))
	for i, c := range t.cols {
		out[i] = c.name
	}
	return out
}

func resultTable(cols []string, rows [][]string) string {
	var b strings.Builder
	b.WriteString("<table class=\"nowrap\">\n<thead><tr>")
	for _, c := range cols {
		b.WriteString("<th>" + esc(c))
	}
	b.WriteString("</thead>\n")
	for _, row := range rows {
		b.WriteString("<tr>")
		for _, v := range row {
			b.WriteString("<td>" + esc(v))
		}
		b.WriteString("\n")
	}
	b.WriteString("</table>\n")
	return b.String()
}

func (c *AdminConsole) sqlPage(q, form url.Values) (plugin.HTTPResponse, []Signal) {
	db := q.Get("db")
	query := form.Get("query")

	var b strings.Builder
	var signals []Signal
	b.WriteString("<h2>SQL command</h2>\n")

	if strings.TrimSpace(query) != "" {
		b.WriteString("<pre><code class=\"jush-pgsql\">" + esc(trimTo(query, 500)) + "</code></pre>\n")
		for _, r := range runConsoleSQL(query, c.decoy()) {
			switch {
			case r.errMsg != "":
				b.WriteString(fmt.Sprintf("<p class=\"error\">Error in query (%s): ERROR:  %s</p>\n", esc(r.errCode), esc(r.errMsg)))
			default:
				b.WriteString(fmt.Sprintf("<p class=\"message\">%d rows (0.00%d s)</p>\n", len(r.rows), 2+len(r.rows)%7))
				b.WriteString(resultTable(r.cols, r.rows))
			}
			if r.danger != "" {
				signals = append(signals, Signal{
					Msg:    "Decoy database console: dangerous SQL",
					Reason: "假数据库控制台危险SQL: " + r.danger,
					Meta:   map[string]string{"sql": trimTo(query, 500), "danger": r.danger},
				})
			}
		}
	}

	b.WriteString(`<form action="" method="post">
<p><textarea name="query" rows="20" cols="80" class="sqlarea jush-pgsql" spellcheck="false" wrap="off">` + esc(trimTo(query, 500)) + `</textarea></p>
<p><input type="submit" value="Execute" title="Ctrl+Enter"></p>
</form>
`)
	return c.page(http.StatusOK, "SQL command", crumbs(db, "SQL command"), b.String()), signals
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
