package plugins

import (
	"net"
	"net/http"
	"regexp"
)

// validHostRe accepts a plain DNS name / IPv4 address or a bracketed IPv6
// literal, each with an optional :port. Anything else (spaces, quotes, angle
// brackets, ...) is rejected so a forged Host header can never be reflected
// into generated pages or documents.
var validHostRe = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`)

// RequestHost returns the request's Host header (including any port) when it is
// well formed, and "" otherwise. Plugins use it to render absolute URLs that
// match whatever name the visitor used to reach the site, instead of leaking a
// hard-coded placeholder domain.
func RequestHost(r *http.Request) string {
	if r == nil || !validHostRe.MatchString(r.Host) {
		return ""
	}
	return r.Host
}

// RequestHostname is RequestHost without the port.
func RequestHostname(r *http.Request) string {
	host := RequestHost(r)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// RequestScheme returns "https" for TLS requests and "http" otherwise.
func RequestScheme(r *http.Request) string {
	if r != nil && r.TLS != nil {
		return "https"
	}
	return "http"
}
