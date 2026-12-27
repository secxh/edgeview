package dashboard

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed web
var webFS embed.FS

var (
	staticFS   fs.FS
	staticETag map[string]string
	indexPage  []byte
	loginPage  string
)

func init() {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err)
	}
	staticFS = sub
	staticETag = make(map[string]string)
	_ = fs.WalkDir(sub, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(path, ".html") {
			return nil
		}
		if b, rerr := fs.ReadFile(sub, path); rerr == nil {
			sum := sha256.Sum256(b)
			staticETag[path] = `"` + hex.EncodeToString(sum[:8]) + `"`
		}
		return nil
	})
	idx, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		panic(err)
	}
	indexPage = idx
	lp, err := fs.ReadFile(sub, "login.html")
	if err != nil {
		panic(err)
	}
	loginPage = string(lp)
}

const loginErrMarker = "<!--ERR-->"

func renderLogin(errMsg string) string {
	if errMsg == "" {
		return loginPage
	}
	return strings.Replace(loginPage, loginErrMarker, `<div class="err" role="alert">`+errMsg+`</div>`, 1)
}

// staticHandler serves the embedded UI assets (CSS, JS, icon). They contain no
// data, so they need no login; the login page itself depends on them.
// Each asset gets a content-derived ETag with Cache-Control: no-cache so
// browsers revalidate on reload and pick up UI updates immediately after deploy.
func staticHandler() http.Handler {
	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(staticFS)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/static/")
		// The HTML pages are served by their own handlers, not as raw files.
		if name == "" || strings.HasSuffix(name, ".html") || strings.Contains(name, "..") {
			http.NotFound(w, r)
			return
		}
		if tag, ok := staticETag[name]; ok {
			w.Header().Set("ETag", tag)
			w.Header().Set("Cache-Control", "no-cache")
			if r.Header.Get("If-None-Match") == tag {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
		fileServer.ServeHTTP(w, r)
	})
}
