package HTTP

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/edgeview/edgeview/v3/internal/historystore"
	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/internal/plugins"
	"github.com/edgeview/edgeview/v3/internal/siteprofile"
	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/edgeview/edgeview/v3/pkg/plugin"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
)

type HTTPStrategy struct{}

// httpSessions holds per-client HTTP conversation history so stateful plugins
// (LLMService decoys) can escalate across repeated requests from the same
// source. It is shared across HTTP services, keyed by service address + host.
var (
	httpSessions    = historystore.NewHistoryStore()
	httpCleanerOnce sync.Once
)

// httpSessionKey derives a stable key grouping a client's requests to one
// HTTP service.
func httpSessionKey(servConf parser.EdgeviewServiceConfiguration, host string) string {
	return "HTTP" + servConf.Address + host
}

type httpResponse struct {
	StatusCode int
	Headers    []string
	Body       string
}

func (httpStrategy HTTPStrategy) Init(servConf parser.EdgeviewServiceConfiguration, tr tracer.Tracer) error {
	// Start the history cleaner exactly once for the shared store.
	httpCleanerOnce.Do(httpSessions.HistoryCleaner)

	serverMux := http.NewServeMux()

	serverMux.HandleFunc("/", newHTTPHandler(servConf, tr))
	srv := newHardenedServer(servConf.Address, serverMux)
	listener, err := net.Listen("tcp", servConf.Address)
	if err != nil {
		log.Errorf("error during init HTTP Protocol: %v", err)
		return err
	}
	listener = newLimitListener(listener, serverMaxConns)
	go func() {
		var err error
		// Launch a TLS supporting server if we are supplied a TLS Key and Certificate.
		// If relative paths are supplied, they are relative to the CWD of the binary.
		// The can be self-signed, only the client will validate this (or not).
		if servConf.TLSKeyPath != "" && servConf.TLSCertPath != "" {
			err = srv.ServeTLS(listener, servConf.TLSCertPath, servConf.TLSKeyPath)
		} else {
			err = srv.Serve(listener)
		}
		if err != nil {
			log.Errorf("error during init HTTP Protocol: %v", err)
			return
		}
	}()

	log.WithFields(log.Fields{
		"port":     servConf.Address,
		"commands": len(servConf.Commands),
	}).Infof("Init service: %s", servConf.Description)
	return nil
}

func newHTTPHandler(servConf parser.EdgeviewServiceConfiguration, tr tracer.Tracer) http.HandlerFunc {
	return func(responseWriter http.ResponseWriter, request *http.Request) {
		start := time.Now()
		var resp httpResponse
		var err error
		// slowCmd is the command whose slow-response settings apply, if any.
		var slowCmd *parser.Command

		// The request event is traced before the answer exists, so give it its ID
		// up front and record the exchange (bytes sent, time held) when the
		// handler ends, however it ends.
		exchangeID := uuid.New().String()
		respSent := 0 // body bytes actually handed to the client
		reqAlert := false
		ctx, modelTrace := tracer.WithModelTrace(request.Context())
		ctx = context.WithValue(ctx, exchangeIDKey{}, exchangeID)
		ctx = context.WithValue(ctx, alertFlagKey{}, &reqAlert)
		request = request.WithContext(ctx)
		defer func() {
			src, _ := realClientAddr(request, servConf.TrustedProxiesNets)
			lure := ""
			if slowCmd != nil {
				lure = slowCmd.Name
				if lure == "" {
					lure = slowCmd.Plugin
				}
				if lure == "" {
					lure = slowCmd.RegexStr
				}
			}
			preview, truncated := "", false
			if request.Method != http.MethodHead {
				preview, truncated = tracer.Preview(resp.Body)
			}
			tracer.RecordExchange(tracer.Exchange{
				EventID:       exchangeID,
				Protocol:      tracer.HTTP.String(),
				Source:        src,
				Surface:       servConf.Description,
				Lure:          lure,
				ReqBytes:      requestSize(request),
				RespBytes:     respSent,
				RespStatus:    resp.StatusCode,
				HeldMs:        heldMilliseconds(time.Since(start)),
				RespPreview:   preview,
				RespTruncated: truncated,
				Model:         modelTrace.Facts(),
			})
		}()

		command, allowedMethods := matchHTTPCommand(servConf.Commands, request)
		if command != nil {
			slowCmd = command
			resp, err = buildHTTPResponse(servConf, tr, *command, request)
			if err != nil {
				log.Errorf("error building http response: %s: %v", request.RequestURI, err)
				resp.StatusCode = 500
				resp.Body = "500 Internal Server Error"
			}
		} else if len(allowedMethods) > 0 {
			resp.StatusCode = http.StatusMethodNotAllowed
			resp.Headers = []string{"Allow:" + strings.Join(allowedMethods, ", ")}
			resp.Body = http.StatusText(http.StatusMethodNotAllowed)
			traceRequest(request, tr, parser.Command{}, servConf.Description, "", servConf.TrustedProxiesNets)
		} else {
			// If none of the main commands matched, and we have a fallback command configured, process it here.
			// The regexp is ignored for fallback commands, as they are catch-all for any request.
			command := servConf.FallbackCommand
			if command.Handler != "" || command.Plugin != "" {
				slowCmd = &command
				resp, err = buildHTTPResponse(servConf, tr, command, request)
				if err != nil {
					log.Errorf("error building http response: %s: %v", request.RequestURI, err)
					resp.StatusCode = 500
					resp.Body = "500 Internal Server Error"
				}
			}
		}
		resp = rewritePlaceholderHost(resp, request)
		resp.Headers, resp.Body = siteprofile.ApplyHTTP(request.URL.Path, resp.Headers, resp.Body)

		// Optional slow response (route delay + adaptive tarpit). The request has
		// already been traced above, so the event is recorded immediately
		// regardless of how long we stall.
		drip := 0
		ip, _ := realClientAddr(request, servConf.TrustedProxiesNets)
		class, stage, reqs, _ := tracer.SourceProfile(ip)
		delay, wantDrip := tarpitPlan(slowCmd, reqAlert, class, stage, reqs, len(resp.Body), siteprofile.Current())
		if delay > 0 || wantDrip > 0 {
			if httpSlowGate.acquire(ip) {
				defer httpSlowGate.release(ip)
				if !sleepCtx(request.Context(), delay) {
					return // client gave up while we were stalling.
				}
				drip = wantDrip
			}
		}

		if drip > 0 {
			// Announce the full size up front (before the status line is sent) so
			// the trickled body still looks like an ordinary sized response.
			resp.Headers = append(slices.Clone(resp.Headers), "Content-Length: "+strconv.Itoa(len(resp.Body)))
		}
		setResponseHeaders(responseWriter, resp.Headers, resp.StatusCode)
		if request.Method != http.MethodHead {
			respSent = len(resp.Body)
		}
		writeBody(request.Context(), responseWriter, request.Method, resp.Body, drip, start.Add(slowResponseBudget))
	}
}

func matchHTTPCommand(commands []parser.Command, request *http.Request) (*parser.Command, []string) {
	var allowedMethods []string
	for i := range commands {
		command := &commands[i]
		if !command.Regex.MatchString(request.RequestURI) {
			continue
		}
		if len(command.Methods) == 0 || slices.Contains(command.Methods, request.Method) {
			return command, nil
		}
		for _, method := range command.Methods {
			if !slices.Contains(allowedMethods, method) {
				allowedMethods = append(allowedMethods, method)
			}
		}
	}
	return nil, allowedMethods
}

func buildHTTPResponse(servConf parser.EdgeviewServiceConfiguration, tr tracer.Tracer, command parser.Command, request *http.Request) (httpResponse, error) {
	resp := httpResponse{
		Body: command.Handler,
		// Clone: plugins below append to Headers, which must never write into
		// the backing array shared with the parsed command configuration.
		Headers:    slices.Clone(command.Headers),
		StatusCode: command.StatusCode,
	}

	// Limit body read to 1MB to prevent DoS attacks
	bodyBytes, err := io.ReadAll(io.LimitReader(request.Body, 1024*1024))
	body := ""
	if err == nil {
		body = string(bodyBytes)
	}
	traceRequest(request, tr, command, servConf.Description, body, servConf.TrustedProxiesNets)

	if command.Plugin != "" {
		host, _ := realClientAddr(request, servConf.TrustedProxiesNets)

		if cp, ok := plugin.GetCommand(command.Plugin); ok {
			cmd := fmt.Sprintf("Method: %s, RequestURI: %s, Body: %s", request.Method, request.RequestURI, body)
			cfg := plugins.ConfigFromServiceConf(servConf)
			if command.DecoyEnabled != nil {
				cfg.DecoyEnabled = *command.DecoyEnabled
			}
			sessionKey := httpSessionKey(servConf, host)
			if !cfg.DecoyEnabled {
				// Model-backed routes keep their own conversation. Sharing the
				// decoy routes' history would advance their disclosure stage.
				sessionKey += "|model|" + command.RegexStr
			}
			histories := httpSessions.Query(sessionKey)
			output, err := cp.Execute(request.Context(), plugin.CommandRequest{
				Command:  cmd,
				ClientIP: host,
				Protocol: "http",
				History:  plugins.MessagesToPlugin(histories),
				Config:   cfg,
			})
			if err != nil {
				if command.Handler != "" {
					// The route's static handler is the fallback when the plugin
					// fails (model down, rate limited, ...), so the visitor sees a
					// normal page instead of a server error.
					log.Warnf("plugin %q failed for %s, serving the static handler: %v", command.Plugin, request.RequestURI, err)
					tracer.ModelTraceFrom(request.Context()).Mark(tracer.ModelFallback)
					resp.Body = command.Handler
					return resp, nil
				}
				resp.Body = "404 Not Found!"
				return resp, fmt.Errorf("plugin %q execute error: %w", command.Plugin, err)
			}
			resp.Body = output
			// Record this exchange so the next request from the same source can
			// escalate the decoy narrative.
			httpSessions.AppendBounded(sessionKey, servConf.MaxHistory,
				plugins.Message{Role: plugins.USER.String(), Content: cmd},
				plugins.Message{Role: plugins.ASSISTANT.String(), Content: output},
			)
		} else if hp, ok := plugin.GetHTTP(command.Plugin); ok {
			// For HTTP-specific plugins (e.g. SiteIndex) that need full
			// request context and return their own status/headers.
			// ServerVersion and ServerName are injected here from service config.
			if command.Plugin == plugins.SiteIndexPluginName {
				maze := &plugins.SiteIndex{
					ServerVersion: servConf.ServerVersion,
					ServerName:    servConf.ServerName,
				}
				mazeResp := maze.HandleRequest(request)
				resp.StatusCode = mazeResp.StatusCode
				resp.Body = mazeResp.Body
				for k, v := range mazeResp.Headers {
					resp.Headers = append(resp.Headers, fmt.Sprintf("%s: %s", k, v))
				}
				resp.Headers = append(resp.Headers, fmt.Sprintf("Content-Type: %s", mazeResp.ContentType))
			} else if command.Plugin == plugins.ServicePortalPluginName {
				clientIP, _ := realClientAddr(request, servConf.TrustedProxiesNets)
				bait := &plugins.ServicePortal{
					ServerVersion: servConf.ServerVersion,
					ServerName:    servConf.ServerName,
					ClientIP:      clientIP,
					Body:          body,
				}
				baitResp := bait.HandleRequest(request)
				resp.StatusCode = baitResp.StatusCode
				resp.Body = baitResp.Body
				for k, v := range baitResp.Headers {
					resp.Headers = append(resp.Headers, fmt.Sprintf("%s: %s", k, v))
				}
				resp.Headers = append(resp.Headers, fmt.Sprintf("Content-Type: %s", baitResp.ContentType))
			} else if cp, ok := hp.(plugins.ContextHTTPPlugin); ok {
				// Plugins that need the real client address / request body and
				// may raise Signals (notable events worth their own trace entry).
				clientIP, _ := realClientAddr(request, servConf.TrustedProxiesNets)
				httpResp, signals := cp.HandleHTTPContext(request, plugins.HTTPContext{
					ClientIP:      clientIP,
					Body:          body,
					ServerName:    servConf.ServerName,
					ServerVersion: servConf.ServerVersion,
				})
				resp.StatusCode = httpResp.StatusCode
				resp.Body = httpResp.Body
				if httpResp.ContentType != "" {
					resp.Headers = append(resp.Headers, fmt.Sprintf("Content-Type: %s", httpResp.ContentType))
				}
				for k, v := range httpResp.Headers {
					resp.Headers = append(resp.Headers, fmt.Sprintf("%s: %s", k, v))
				}
				for _, sig := range signals {
					traceSignal(request, tr, command, servConf, sig)
				}
			} else {
				httpResp := hp.HandleHTTP(request)
				resp.StatusCode = httpResp.StatusCode
				resp.Body = httpResp.Body
				resp.Headers = append(resp.Headers, fmt.Sprintf("Content-Type: %s", httpResp.ContentType))
				for k, v := range httpResp.Headers {
					resp.Headers = append(resp.Headers, fmt.Sprintf("%s: %s", k, v))
				}
			}
		} else {
			log.Warnf("unknown plugin %q, skipping", command.Plugin)
		}
	}

	return resp, nil
}

func traceRequest(request *http.Request, tr tracer.Tracer, command parser.Command, HoneypotDescription, body string, trustedProxies []*net.IPNet) {
	host, port := realClientAddr(request, trustedProxies)

	remoteAddr := host
	if port != "" {
		remoteAddr = net.JoinHostPort(host, port)
	}
	event := tracer.Event{
		Msg:             "HTTP New request",
		RequestURI:      request.RequestURI,
		Protocol:        tracer.HTTP.String(),
		HTTPMethod:      request.Method,
		Body:            body,
		HostHTTPRequest: request.Host,
		UserAgent:       request.UserAgent(),
		Cookies:         mapCookiesToString(request.Cookies()),
		Headers:         mapHeaderToString(request.Header),
		HeadersMap:      request.Header,
		Status:          tracer.Stateless.String(),
		RemoteAddr:      remoteAddr,
		SourceIp:        host,
		SourcePort:      port,
		ID:              requestEventID(request),
		Description:     HoneypotDescription,
		Handler:         command.Name,
	}
	// Capture the TLS details from the request, if provided.
	if request.TLS != nil {
		event.Msg = "HTTPS New Request"
		event.TLSServerName = request.TLS.ServerName
	}
	// Classify the request so the dashboard can surface only high-value
	// attack/scan activity by default. Logging is unaffected.
	event.Level, event.AlertReason = classifyRequest(request, command, host, body)
	if event.Level == levelAlert {
		if flag, ok := request.Context().Value(alertFlagKey{}).(*bool); ok && flag != nil {
			*flag = true
		}
	}
	tr.TraceEvent(event)
}

// traceSignal records a plugin Signal as its own high-priority event, carrying
// the same request context as the regular request event so the two correlate.
func traceSignal(request *http.Request, tr tracer.Tracer, command parser.Command, servConf parser.EdgeviewServiceConfiguration, sig plugins.Signal) {
	host, port := realClientAddr(request, servConf.TrustedProxiesNets)
	remoteAddr := host
	if port != "" {
		remoteAddr = net.JoinHostPort(host, port)
	}
	tr.TraceEvent(tracer.Event{
		Msg:             sig.Msg,
		RequestURI:      request.RequestURI,
		Protocol:        tracer.HTTP.String(),
		HTTPMethod:      request.Method,
		HostHTTPRequest: request.Host,
		UserAgent:       request.UserAgent(),
		Status:          tracer.Stateless.String(),
		RemoteAddr:      remoteAddr,
		SourceIp:        host,
		SourcePort:      port,
		ID:              uuid.New().String(),
		Description:     servConf.Description,
		Handler:         command.Name,
		Metadata:        sig.Meta,
		Level:           levelAlert,
		AlertReason:     sig.Reason,
	})
}

// realClientAddr returns the host and port of the real client.
//
// The immediate TCP peer (request.RemoteAddr) is the only non-spoofable source
// of identity: it is set by Go's net/http server from the socket peer address.
// X-Forwarded-For and X-Real-IP are application-level headers and trivially
// forgeable when the honeypot is reachable directly from the Internet.
//
// Algorithm:
//   - If trustedProxies is empty OR the immediate peer is not in trustedProxies,
//     headers are ignored entirely and the peer address is returned. This
//     protects deployments where edgeview is exposed directly: an attacker
//     setting "X-Forwarded-For: 8.8.8.8" cannot make us log 8.8.8.8.
//   - If the peer is a trusted proxy, X-Forwarded-For is parsed right-to-left
//     and the first entry that is NOT itself a trusted hop is treated as the
//     real client. This neutralizes XFF poisoning, where a client sends a
//     pre-filled XFF and the trusted proxy appends the real peer to it
//     ("spoofed, real-peer"): walking from the right skips the trusted hops
//     until the legitimate client IP appears.
//   - If XFF is empty or contains only trusted hops, X-Real-IP is consulted as
//     a single-hop fallback. If it too is missing or trusted, the peer
//     address is returned.
//
// The returned port mirrors the peer's port; XFF/X-Real-IP do not carry port
// information, so when the address comes from a header the port is empty.
func realClientAddr(r *http.Request, trustedProxies []*net.IPNet) (host, port string) {
	host, port, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
		port = ""
	}
	if len(trustedProxies) == 0 {
		return host, port
	}
	peerIP := net.ParseIP(host)
	if peerIP == nil || !ipInNets(peerIP, trustedProxies) {
		return host, port
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(parts[i])
			if candidate == "" {
				continue
			}
			ip := net.ParseIP(candidate)
			if ip == nil {
				continue
			}
			if !ipInNets(ip, trustedProxies) {
				return candidate, ""
			}
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-Ip")); xri != "" {
		if ip := net.ParseIP(xri); ip != nil && !ipInNets(ip, trustedProxies) {
			return xri, ""
		}
	}
	return host, port
}

func ipInNets(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func mapHeaderToString(headers http.Header) string {
	headersString := ""

	for key := range headers {
		for _, values := range headers[key] {
			headersString += fmt.Sprintf("[Key: %s, values: %s],", key, values)
		}
	}

	return headersString
}

func mapCookiesToString(cookies []*http.Cookie) string {
	cookiesString := ""

	for _, cookie := range cookies {
		cookiesString += cookie.String()
	}

	return cookiesString
}

func setResponseHeaders(responseWriter http.ResponseWriter, headers []string, statusCode int) {
	for _, headerStr := range headers {
		key, value, ok := splitHeader(headerStr)
		if !ok {
			continue
		}
		canonical := http.CanonicalHeaderKey(key)
		if singletonHeaders[canonical] && responseWriter.Header().Get(canonical) != "" {
			continue // first source wins; never emit duplicates of these.
		}
		responseWriter.Header().Add(canonical, value)
	}
	// http.StatusText(statusCode): empty string if the code is unknown.
	if len(http.StatusText(statusCode)) > 0 {
		responseWriter.WriteHeader(statusCode)
	}
}

// exchangeIDKey carries the request event's ID from the handler to traceRequest
// so the exchange recorded later can be linked to it.
type exchangeIDKey struct{}
type alertFlagKey struct{}

// requestEventID returns the ID the handler reserved for this request, or a
// fresh one when the request did not come through the handler.
func requestEventID(r *http.Request) string {
	if id, ok := r.Context().Value(exchangeIDKey{}).(string); ok && id != "" {
		return id
	}
	return uuid.New().String()
}

// heldMilliseconds keeps a finished response from being stored as zero delay.
// Sub-millisecond handling still occupied the client, so it counts as 1 ms.
func heldMilliseconds(elapsed time.Duration) int64 {
	if elapsed <= 0 {
		return 0
	}
	ms := elapsed.Round(time.Millisecond).Milliseconds()
	if ms < 1 {
		return 1
	}
	return ms
}

// requestSize approximates the bytes the client sent: request line, headers and
// declared body length.
func requestSize(r *http.Request) int {
	n := len(r.Method) + len(r.RequestURI) + len(r.Proto) + 4
	for k, vs := range r.Header {
		for _, v := range vs {
			n += len(k) + len(v) + 4
		}
	}
	if r.ContentLength > 0 {
		n += int(r.ContentLength)
	}
	return n
}
