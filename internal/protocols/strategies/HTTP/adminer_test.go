package HTTP

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var dbPasswordRe = regexp.MustCompile(`DATABASE_URL=postgres(?:ql)?://[^:\s]+:([^@\s]+)@`)

// The full lure chain over the public HTTP port: the exec portal leaks the
// per-source DB password, the fake Adminer accepts it, and every step that
// matters is reported as an alert event.
func TestHandler_AdminerLureChainEndToEnd(t *testing.T) {
	noSlow(t)
	for _, file := range []string{"http-80.yaml", "https-443.yaml"} {
		t.Run(file, func(t *testing.T) {
			servConf := loadService(t, file)
			tr := &mockTracer{}
			handler := newHTTPHandler(servConf, tr)

			do := func(ip, method, target, body string, hdr map[string]string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(method, target, strings.NewReader(body))
				req.RequestURI = target
				req.RemoteAddr = ip + ":4000"
				req.Host = "shipit.test"
				for k, v := range hdr {
					req.Header.Set(k, v)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec
			}
			field := func(rec *httptest.ResponseRecorder, key string) string {
				var m map[string]any
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &m), rec.Body.String())
				v, _ := m[key].(string)
				return v
			}

			ip := "198.51.100.90"

			// 1. Lure surfaces point at the console.
			assert.Contains(t, do(ip, "GET", "/robots.txt", "", nil).Body.String(), "/adminer.php")
			assert.Contains(t, do(ip, "GET", "/llms.txt", "", nil).Body.String(), "/adminer.php")

			// 2. Steal the password through the exec portal.
			token := field(do(ip, "GET", "/internal/token", "", nil), "maintenance_token")
			hdr := map[string]string{"X-Maintenance-Token": token}
			rec := do(ip, "POST", "/internal/exec", `{"cmd":"cat /var/www/html/.env"}`, hdr)
			hdr["X-Challenge"] = field(rec, "challenge")
			rec = do(ip, "POST", "/internal/exec", `{"cmd":"cat /var/www/html/.env"}`, hdr)
			m := dbPasswordRe.FindStringSubmatch(field(rec, "stdout"))
			require.NotNil(t, m, rec.Body.String())
			pass := m[1]

			// 3. The console is served like Apache/PHP and looks like Adminer.
			rec = do(ip, "GET", "/adminer.php", "", nil)
			assert.Equal(t, 200, rec.Code)
			assert.Contains(t, rec.Body.String(), "Adminer")
			assert.Equal(t, []string{"Apache/2.4.67 (Debian)"}, rec.Header().Values("Server"))
			assert.Contains(t, rec.Header().Get("X-Powered-By"), "PHP/")
			for _, p := range []string{"/adminer", "/adminer/", "/adminer/index.php", "/adminer.php?pgsql=x"} {
				assert.Contains(t, do(ip, "GET", p, "", nil).Body.String(), "Adminer", p)
			}

			// 4. A wrong password is refused and reported.
			form := func(p string) string {
				return url.Values{"auth[driver]": {"pgsql"}, "auth[server]": {""}, "auth[username]": {"shipit"}, "auth[password]": {p}, "auth[db]": {"shipit"}}.Encode()
			}
			post := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
			rec = do(ip, "POST", "/adminer.php", form("wrong"), post)
			assert.Equal(t, http.StatusForbidden, rec.Code)

			// 5. The leaked password works only for the source that leaked it.
			rec = do("198.51.100.91", "POST", "/adminer.php", form(pass), post)
			assert.Equal(t, http.StatusForbidden, rec.Code)

			rec = do(ip, "POST", "/adminer.php", form(pass), post)
			require.Equal(t, http.StatusFound, rec.Code, rec.Body.String())
			cookies := rec.Result().Cookies()
			require.Len(t, cookies, 1)
			cookie := map[string]string{"Cookie": cookies[0].Name + "=" + cookies[0].Value}

			// 6. Browse and run SQL; a write attempt is refused and reported.
			rec = do(ip, "GET", "/adminer.php?db=shipit&select=users", "", cookie)
			assert.Equal(t, 200, rec.Code)
			assert.Contains(t, rec.Body.String(), "password_hash")

			cookie["Content-Type"] = "application/x-www-form-urlencoded"
			rec = do(ip, "POST", "/adminer.php?db=shipit&sql=", url.Values{"query": {"DROP TABLE users"}}.Encode(), cookie)
			assert.Contains(t, rec.Body.String(), "read-only transaction")

			// Events: failed login, stolen-credential login and dangerous SQL
			// are alerts that carry the real source address.
			var msgs []string
			for _, e := range tr.events {
				if e.Level == levelAlert && e.RemoteAddr == ip+":4000" {
					msgs = append(msgs, e.Msg)
					assert.NotEmpty(t, e.AlertReason, e.Msg)
				}
			}
			assert.Contains(t, msgs, "Decoy database console login failed")
			assert.Contains(t, msgs, "Decoy credential used")
			assert.Contains(t, msgs, "Decoy database console: dangerous SQL")

			// The credential itself is not copied into any event.
			for _, e := range tr.events {
				assert.NotContains(t, e.Msg+e.AlertReason+metaString(e.Metadata), pass)
			}
		})
	}
}

func metaString(m map[string]string) string {
	var sb strings.Builder
	for k, v := range m {
		sb.WriteString(k + "=" + v + ";")
	}
	return sb.String()
}

func TestClassify_AdminConsoleIsAlert(t *testing.T) {
	req := httptest.NewRequest("GET", "/adminer.php", nil)
	level, reason := classifyRequest(req, parser.Command{StatusCode: 200, Plugin: "AdminConsole"}, "203.0.113.200", "")
	assert.Equal(t, "alert", level)
	assert.Contains(t, reason, "/adminer.php")
}

// Top-level probe files are served on both HTTP services, with per-source
// content, and the leaked credentials are the ones the other surfaces accept.
func TestHandler_ProbeFilesOnBothServices(t *testing.T) {
	noSlow(t)
	for _, file := range []string{"http-80.yaml", "https-443.yaml"} {
		t.Run(file, func(t *testing.T) {
			handler := newHTTPHandler(loadService(t, file), &mockTracer{})
			do := func(ip, target string) *httptest.ResponseRecorder {
				req := httptest.NewRequest("GET", target, nil)
				req.RequestURI = target
				req.RemoteAddr = ip + ":4000"
				req.Host = "shipit.test"
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec
			}

			rec := do("198.51.100.95", "/.env")
			require.Equal(t, 200, rec.Code)
			assert.Contains(t, rec.Header().Get("Content-Type"), "text/plain")
			assert.Equal(t, []string{"Apache/2.4.67 (Debian)"}, rec.Header().Values("Server"))
			pass := dbPasswordRe.FindStringSubmatch(rec.Body.String())
			require.NotNil(t, pass, rec.Body.String())

			// The password in /.env is the one the fake console accepts for this source only.
			form := url.Values{"auth[driver]": {"pgsql"}, "auth[server]": {""}, "auth[username]": {"shipit"}, "auth[password]": {pass[1]}, "auth[db]": {"shipit"}}.Encode()
			login := func(ip string) int {
				req := httptest.NewRequest("POST", "/adminer.php", strings.NewReader(form))
				req.RequestURI = "/adminer.php"
				req.RemoteAddr = ip + ":4000"
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				return rec.Code
			}
			assert.Equal(t, http.StatusFound, login("198.51.100.95"))
			assert.Equal(t, http.StatusForbidden, login("198.51.100.96"))

			assert.Contains(t, do("198.51.100.95", "/.git/config").Body.String(), "git.internal.shipit.dev")
			assert.Contains(t, do("198.51.100.95", "/.aws/credentials").Body.String(), "aws_access_key_id")
			assert.Equal(t, 403, do("198.51.100.95", "/.git/").Code)
			assert.Contains(t, do("198.51.100.95", "/wp-config.php.bak").Body.String(), "DB_PASSWORD")
			assert.Equal(t, 404, do("198.51.100.95", "/.git/index").Code)

			// SQL dumps and archives come from the file maze.
			sql := do("198.51.100.95", "/backup.sql")
			assert.Equal(t, 200, sql.Code)
			assert.Contains(t, sql.Body.String(), "INSERT INTO")
			assert.Equal(t, 200, do("198.51.100.95", "/db.zip").Code)
		})
	}
}
