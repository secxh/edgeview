package HTTP

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/edgeview/edgeview/v3/internal/plugins"
)

// Listener hardening. A deception service is exposed to the whole Internet, so
// it must not be trivially exhaustible (slowloris, connection floods) while it
// is busy wasting an attacker's budget. These limits are deliberately generous
// for real clients (scanners, crawlers, AI agents) but bound every connection.
const (
	serverReadHeaderTimeout = 10 * time.Second
	serverReadTimeout       = 30 * time.Second
	// serverWriteTimeout bounds a whole response, including any future
	// deliberately delayed/dripped bodies.
	serverWriteTimeout = 120 * time.Second
	serverIdleTimeout  = 60 * time.Second
	serverMaxHeader    = 64 << 10
	// serverMaxConns caps concurrently served connections per listener.
	serverMaxConns = 2048
)

// newHardenedServer builds an http.Server with bounded timeouts and header size.
func newHardenedServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
		MaxHeaderBytes:    serverMaxHeader,
	}
}

// limitListener bounds the number of simultaneously open connections. Excess
// connections wait in the kernel accept backlog until a slot frees up.
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func newLimitListener(l net.Listener, n int) net.Listener {
	if n <= 0 {
		return l
	}
	return &limitListener{Listener: l, sem: make(chan struct{}, n)}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// singletonHeaders are headers that must appear at most once in a response.
// When several sources (service config and plugin) provide one, the first
// value wins, so the service configuration always overrides a plugin default.
// Emitting a duplicate (e.g. two Server headers) is an obvious fingerprint.
var singletonHeaders = map[string]bool{
	"Server":         true,
	"Content-Type":   true,
	"Content-Length": true,
	"Location":       true,
	"Date":           true,
	"Etag":           true,
	"Last-Modified":  true,
	"Expires":        true,
}

// splitHeader splits a "Key: value" header line on the FIRST colon only, so
// values that themselves contain colons (URLs in Location/Link, dates) survive.
func splitHeader(line string) (key, value string, ok bool) {
	i := strings.Index(line, ":")
	if i <= 0 {
		return "", "", false
	}
	key = strings.TrimSpace(line[:i])
	value = strings.TrimSpace(line[i+1:])
	if key == "" {
		return "", "", false
	}
	return key, value, true
}

// placeholderHost is the stand-in domain baked into static WordPress fixtures
// and plugin output. It is a giveaway to any visitor, so it is rewritten to the
// host the client actually requested.
const placeholderHost = "example.org"

// rewritePlaceholderHost replaces the placeholder domain in the response body
// and headers with the request's own host and scheme. Responses that do not
// mention the placeholder, and requests whose Host header is malformed, are
// returned untouched.
func rewritePlaceholderHost(resp httpResponse, request *http.Request) httpResponse {
	host := plugins.RequestHost(request)
	if host == "" {
		return resp
	}
	scheme := plugins.RequestScheme(request)
	origin := scheme + "://" + host

	replacer := strings.NewReplacer(
		`https:\/\/`+placeholderHost, scheme+`:\/\/`+host,
		`http:\/\/`+placeholderHost, scheme+`:\/\/`+host,
		"https%3A%2F%2F"+placeholderHost, url.QueryEscape(origin),
		"http%3A%2F%2F"+placeholderHost, url.QueryEscape(origin),
		"https://"+placeholderHost, origin,
		"http://"+placeholderHost, origin,
		placeholderHost, host,
	)

	if strings.Contains(resp.Body, placeholderHost) {
		resp.Body = replacer.Replace(resp.Body)
	}
	for _, h := range resp.Headers {
		if strings.Contains(h, placeholderHost) {
			// Never edit the slice shared with the parsed command config.
			headers := make([]string, len(resp.Headers))
			for i, hh := range resp.Headers {
				headers[i] = replacer.Replace(hh)
			}
			resp.Headers = headers
			break
		}
	}
	return resp
}
