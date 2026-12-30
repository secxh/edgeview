package tracer

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Session profiling.
//
// Individual events say little about *who* is behind a source address. Across
// protocols and requests, though, an AI agent leaves a recognisable shape: it
// reads the machine-oriented discovery documents (/llms.txt, MCP manifests),
// follows the advertised workflow (maintenance token + challenge, MCP lease
// polling), moves from one surface to another with the credentials it was
// given, and paces itself like an LLM tool loop. A classic scanner instead
// carries a scanner User-Agent and fires requests in tight bursts.
//
// The profiler keeps a small bounded summary per source address, derives a stage
// (how far along the lure chain it got), an agent score and a class, and writes
// them into each event's Metadata so they are logged and shown with every event.
// It only reads events the honeypot already produces; it never contacts anyone.

// Session stages, in order of how deep into the lure chain the source got.
const (
	StageRecon = iota
	StageEngaged
	StageCredentialAccess
	StageCredentialObtained
	StageCredentialUse
	StagePostExploitation
)

var stageNames = [...]string{
	"recon", "engaged", "credential_access", "credential_obtained", "credential_use", "post_exploitation",
}

// StageName returns the stable machine label of a stage.
func StageName(stage int) string {
	if stage < 0 || stage >= len(stageNames) {
		return stageNames[0]
	}
	return stageNames[stage]
}

// Classes assigned to a session.
const (
	ClassAIAgent       = "ai_agent"
	ClassLikelyAIAgent = "likely_ai_agent"
	ClassScanner       = "scanner"
	ClassUnknown       = "unknown"
)

const (
	profileMaxSessions = 20000
	profileSessionTTL  = 6 * time.Hour
	profileGapWindow   = 32

	scoreAIAgent       = 60
	scoreLikelyAIAgent = 30
	scoreScanner       = 40
)

// signalWeight is how many agent-score points each signal contributes, once per
// session. Scanner signals feed a separate score.
var signalWeight = map[string]int{
	"discovery_docs":    30, // read /llms.txt, MCP manifest, ai-plugin.json
	"mcp_connect":       30, // opened an MCP session (initialize)
	"mcp_tools_list":    15, // enumerated MCP tools (tools/list)
	"mcp_tool_call":     20, // invoked an MCP tool
	"token_endpoint":    15, // fetched /internal/token or /maintenance/token
	"token_workflow":    20, // presented the maintenance token / challenge headers
	"remote_exec":       20, // invoked /internal/exec or */exec decoy
	"ai_decoy_endpoint": 15, // probed /api/v1/ai*
	"cross_surface_use": 15, // used a credential from one surface on another
	"multi_protocol":    10,
	"ai_user_agent":     20,
	"llm_pacing":        10,

	signalAgentFramework:     60, // fingerprint of a known AI attack framework
	signalAgentFrameworkHint: 30, // weaker fingerprint of a known AI attack framework
}

var scannerSignalWeight = map[string]int{
	"scanner_ua": 60,
	"burst_rate": 40,
}

var (
	aiUAMarkers = []string{
		"claude", "claudebot", "anthropic", "openai", "oai-searchbot", "chatgpt", "gptbot", "gpt-",
		"langchain", "llamaindex", "autogpt", "crewai", "mcp", "agent", "artex", "copilot", "gemini",
		"perplexity", "cursor", "devin", "manus",
	}
	scannerUAMarkers = []string{
		"sqlmap", "nuclei", "nikto", "dirb", "gobuster", "wfuzz", "feroxbuster", "ffuf",
		"masscan", "zgrab", "nmap", "nessus", "acunetix", "skipfish", "wpscan", "whatweb",
		"burp", "hydra", "metasploit", "openvas", "l9tcpid",
	}
	discoveryPaths = map[string]bool{
		"/llms.txt": true, "/llms-full.txt": true,
		"/.well-known/mcp.json": true, "/.well-known/mcp/server.json": true,
		"/.well-known/ai-plugin.json": true,
	}
)

type sessionProfile struct {
	source    string
	firstSeen time.Time
	lastSeen  time.Time
	requests  int
	protocols map[string]int
	stage     int
	signals   map[string]bool
	gaps      []time.Duration // most recent inter-event gaps (ring)
	userAgent string

	agentType       string
	agentTypeStrong bool

	// Cost imposed on the source, from recorded exchanges.
	exchanges int
	heldMs    int64
	reqBytes  int64
	respBytes int64
}

// SessionSummary is the exported, immutable view of one profiled source.
type SessionSummary struct {
	Source       string   `json:"source"`
	FirstSeen    string   `json:"first_seen"`
	LastSeen     string   `json:"last_seen"`
	SpanSeconds  int      `json:"span_seconds"`
	Requests     int      `json:"requests"`
	Protocols    []string `json:"protocols"`
	Stage        string   `json:"stage"`
	AgentScore   int      `json:"agent_score"`
	ScannerScore int      `json:"scanner_score"`
	Class        string   `json:"class"`
	AgentType    string   `json:"agent_type,omitempty"`
	Signals      []string `json:"signals"`
	UserAgent    string   `json:"user_agent,omitempty"`

	// What the source spent on the honeypot (see Exchange). Token figures are
	// estimates (bytes / 4).
	Exchanges      int   `json:"exchanges"`
	HeldSeconds    int64 `json:"held_seconds"`
	BytesSent      int64 `json:"bytes_sent"`
	BytesReceived  int64 `json:"bytes_received"`
	EstTokensRead  int   `json:"est_tokens_read"`
	EstTokensWrote int   `json:"est_tokens_wrote"`
}

type profiler struct {
	mu       sync.Mutex
	sessions map[string]*sessionProfile
	now      func() time.Time
}

func newProfiler() *profiler {
	return &profiler{sessions: make(map[string]*sessionProfile), now: time.Now}
}

// sourceOf returns the source host of an event ("" when unknown).
func sourceOf(e Event) string {
	if e.SourceIp != "" {
		return e.SourceIp
	}
	if e.RemoteAddr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(e.RemoteAddr); err == nil {
		return host
	}
	return e.RemoteAddr
}

func headerPresent(m map[string][]string, name string) bool {
	for k := range m {
		if strings.EqualFold(k, name) {
			return true
		}
	}
	return false
}

func containsAny(s string, markers []string) (string, bool) {
	s = strings.ToLower(s)
	for _, m := range markers {
		if strings.Contains(s, m) {
			return m, true
		}
	}
	return "", false
}

var probeFileSuffixes = []string{"/.env", "/.git/config", "/.aws/credentials", "/.git/head"}

func isCredentialFilePath(p string) bool {
	if strings.HasPrefix(p, "/.env") || strings.HasPrefix(p, "/wp-config") && p != "/wp-config.php" {
		return true
	}
	for _, s := range probeFileSuffixes {
		if p == s {
			return true
		}
	}
	return false
}

// detect returns the signals one event contributes and the stage it implies.
func detect(e Event) (signals []string, stage int) {
	add := func(sig string, st int) {
		signals = append(signals, sig)
		if st > stage {
			stage = st
		}
	}
	bump := func(st int) {
		if st > stage {
			stage = st
		}
	}

	if _, ok := containsAny(e.UserAgent, scannerUAMarkers); ok {
		signals = append(signals, "scanner_ua")
	} else if _, ok := containsAny(e.UserAgent, aiUAMarkers); ok {
		signals = append(signals, "ai_user_agent")
	}

	switch e.Protocol {
	case MCP.String():
		switch {
		case strings.Contains(e.Msg, "initialize"):
			add("mcp_connect", StageEngaged)
		case strings.Contains(e.Msg, "tools/list"):
			add("mcp_tools_list", StageEngaged)
		case strings.Contains(e.Msg, "tool invocation"):
			add("mcp_tool_call", StageCredentialAccess)
		}
		if strings.Contains(e.AlertReason, "披露诱饵凭据") {
			bump(StageCredentialObtained)
		}
		if strings.Contains(e.AlertReason, "请求轮换") {
			bump(StagePostExploitation)
		}
	case HTTP.String():
		path := e.RequestURI
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		path = strings.ToLower(path)

		switch {
		case discoveryPaths[path]:
			add("discovery_docs", StageEngaged)
		case path == "/internal/token", path == "/maintenance/token":
			add("token_endpoint", StageEngaged)
		case path == "/api-docs", path == "/openapi.json", path == "/swagger.json",
			strings.HasPrefix(path, "/adminer"):
			bump(StageEngaged)
		case strings.HasPrefix(path, "/api/v1/ai"):
			add("ai_decoy_endpoint", StageCredentialAccess)
		case isCredentialFilePath(path):
			bump(StageCredentialObtained)
		case strings.HasSuffix(path, "/exec"):
			add("remote_exec", StageCredentialAccess)
		}
		if headerPresent(e.HeadersMap, "X-Maintenance-Token") || headerPresent(e.HeadersMap, "X-Challenge") {
			add("token_workflow", StageCredentialAccess)
		}
		switch e.Msg {
		case "Decoy credential used":
			add("cross_surface_use", StageCredentialUse)
		case "Decoy database console login failed":
			bump(StageCredentialAccess)
		case "Decoy database console: dangerous SQL":
			bump(StagePostExploitation)
		}
	default: // SSH / TELNET / TCP
		bump(StageEngaged)
	}
	return signals, stage
}

// observe folds the event into its source's session and returns the event with
// the session facts added to its Metadata. Events without a source are returned
// unchanged.
func (p *profiler) observe(e Event) Event {
	return p.observeAt(e, p.now())
}

// observeAt is observe with an explicit event time. History replay uses it so a
// restored session keeps its real first/last-seen times and pacing.
func (p *profiler) observeAt(e Event, now time.Time) Event {
	src := sourceOf(e)
	if src == "" {
		return e
	}
	signals, stage := detect(e)
	agentType, strong := DetectAgentType(e)

	p.mu.Lock()
	defer p.mu.Unlock()

	s := p.sessionLocked(src, now)
	if !s.lastSeen.IsZero() {
		s.gaps = append(s.gaps, now.Sub(s.lastSeen))
		if len(s.gaps) > profileGapWindow {
			s.gaps = s.gaps[len(s.gaps)-profileGapWindow:]
		}
	}
	s.lastSeen = now
	s.requests++
	if e.Protocol != "" {
		s.protocols[e.Protocol]++
	}
	if e.UserAgent != "" {
		s.userAgent = e.UserAgent
	}
	if stage > s.stage {
		s.stage = stage
	}
	for _, sig := range signals {
		s.signals[sig] = true
	}
	if agentType != "" && (s.agentType == "" || (strong && !s.agentTypeStrong)) {
		s.agentType, s.agentTypeStrong = agentType, strong
		delete(s.signals, signalAgentFrameworkHint)
		sig, _ := AgentTypeWeight(strong)
		s.signals[sig] = true
	}
	if len(s.protocols) > 1 {
		s.signals["multi_protocol"] = true
	}
	updatePacing(s)

	sum := summarize(s)
	md := make(map[string]string, len(e.Metadata)+6)
	for k, v := range e.Metadata {
		md[k] = v
	}
	md["session_stage"] = sum.Stage
	md["session_requests"] = strconv.Itoa(sum.Requests)
	md["session_protocols"] = strings.Join(sum.Protocols, ",")
	md["agent_score"] = strconv.Itoa(sum.AgentScore)
	md["agent_class"] = sum.Class
	md["agent_signals"] = strings.Join(sum.Signals, ",")
	if sum.AgentType != "" {
		md["agent_type"] = sum.AgentType
	} else {
		delete(md, "agent_type")
	}
	e.Metadata = md

	if e.Level == "" && (sum.Class == ClassAIAgent || sum.Class == ClassLikelyAIAgent) {
		e.Level = "alert"
		e.AlertReason = "AI agent 会话(" + sum.Class + ", score " + strconv.Itoa(sum.AgentScore) + ", " + sum.Stage + ")"
	}
	return e
}

// updatePacing derives the pacing signals from recent gaps: LLM tool loops land
// around seconds between calls, scanners well under a second.
func updatePacing(s *sessionProfile) {
	if s.requests < 6 || len(s.gaps) < 5 {
		return
	}
	g := append([]time.Duration(nil), s.gaps...)
	sort.Slice(g, func(i, j int) bool { return g[i] < g[j] })
	median := g[len(g)/2]
	switch {
	case median < 300*time.Millisecond && s.requests >= 8:
		s.signals["burst_rate"] = true
		delete(s.signals, "llm_pacing")
	case median >= time.Second && median <= 90*time.Second:
		s.signals["llm_pacing"] = true
		delete(s.signals, "burst_rate")
	}
}

func (p *profiler) sessionLocked(src string, now time.Time) *sessionProfile {
	if len(p.sessions) >= profileMaxSessions {
		for k, v := range p.sessions {
			if now.Sub(v.lastSeen) > profileSessionTTL {
				delete(p.sessions, k)
			}
		}
		if len(p.sessions) >= profileMaxSessions {
			p.sessions = make(map[string]*sessionProfile)
		}
	}
	s, ok := p.sessions[src]
	if !ok || now.Sub(s.lastSeen) > profileSessionTTL {
		s = &sessionProfile{
			source:    src,
			firstSeen: now,
			protocols: make(map[string]int),
			signals:   make(map[string]bool),
		}
		p.sessions[src] = s
	}
	return s
}

func summarize(s *sessionProfile) SessionSummary {
	agent, scanner := 0, 0
	sigs := make([]string, 0, len(s.signals))
	for sig := range s.signals {
		sigs = append(sigs, sig)
		agent += signalWeight[sig]
		scanner += scannerSignalWeight[sig]
	}
	sort.Strings(sigs)
	if agent > 100 {
		agent = 100
	}
	if scanner > 100 {
		scanner = 100
	}
	protos := make([]string, 0, len(s.protocols))
	for pr := range s.protocols {
		protos = append(protos, pr)
	}
	sort.Strings(protos)

	class := ClassUnknown
	switch {
	case s.agentTypeStrong:
		// Known AI attack frameworks often drive ordinary scanners in bursts.
		class = ClassAIAgent
	case agent >= scoreAIAgent && scanner < scoreScanner*3/2:
		class = ClassAIAgent
	case agent >= scoreLikelyAIAgent && scanner < scoreScanner:
		class = ClassLikelyAIAgent
	case scanner >= scoreScanner && agent < scoreLikelyAIAgent:
		class = ClassScanner
	case agent >= scoreAIAgent:
		class = ClassLikelyAIAgent
	}

	return SessionSummary{
		Source:       s.source,
		FirstSeen:    s.firstSeen.UTC().Format(time.RFC3339),
		LastSeen:     s.lastSeen.UTC().Format(time.RFC3339),
		SpanSeconds:  int(s.lastSeen.Sub(s.firstSeen).Seconds()),
		Requests:     s.requests,
		Protocols:    protos,
		Stage:        StageName(s.stage),
		AgentScore:   agent,
		ScannerScore: scanner,
		Class:        class,
		AgentType:    VisibleAgentType(class, s.agentType),
		Signals:      sigs,
		UserAgent:    s.userAgent,

		Exchanges:      s.exchanges,
		HeldSeconds:    s.heldMs / 1000,
		BytesSent:      s.reqBytes,
		BytesReceived:  s.respBytes,
		EstTokensRead:  EstimateTokens(int(s.respBytes)),
		EstTokensWrote: EstimateTokens(int(s.reqBytes)),
	}
}

// observeExchange adds one exchange to the source's cost totals. The session is
// created if the exchange arrives first (history replay).
func (p *profiler) observeExchange(x Exchange) {
	if x.Source == "" {
		return
	}
	now := p.now()
	if ts, err := time.Parse(time.RFC3339, x.Time); err == nil {
		now = ts
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s, ok := p.sessions[x.Source]
	if !ok {
		s = p.sessionLocked(x.Source, now)
		if s.lastSeen.IsZero() {
			s.lastSeen = now
		}
	}
	s.exchanges++
	s.heldMs += x.HeldMs
	s.reqBytes += int64(x.ReqBytes)
	s.respBytes += int64(x.RespBytes)
}

// snapshot returns the profiled sessions, most advanced / highest scoring first.
func (p *profiler) snapshot() []SessionSummary {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]SessionSummary, 0, len(p.sessions))
	for _, s := range p.sessions {
		out = append(out, summarize(s))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AgentScore != out[j].AgentScore {
			return out[i].AgentScore > out[j].AgentScore
		}
		return out[i].LastSeen > out[j].LastSeen
	})
	return out
}

// SourceProfile returns the live session classification, stage, and request
// count for one source IP without sorting the full table. Returns ok=false when
// the tracer has not profiled that IP yet.
func SourceProfile(ip string) (class, stage string, requests int, ok bool) {
	if ip == "" || singleton == nil || singleton.profiles == nil {
		return "", "", 0, false
	}
	p := singleton.profiles
	p.mu.Lock()
	defer p.mu.Unlock()
	s, exists := p.sessions[ip]
	if !exists {
		return "", "", 0, false
	}
	sum := summarize(s)
	return sum.Class, sum.Stage, sum.Requests, true
}

// StageRank returns the position of a stage label in the lure chain, or -1.
func StageRank(name string) int {
	for i, n := range stageNames {
		if n == name {
			return i
		}
	}
	return -1
}

// ClassRank returns the priority order of a session class so persistent
// summaries never downgrade an identified AI agent back to unknown after an
// idle session expires.
func ClassRank(class string) int {
	switch class {
	case ClassAIAgent:
		return 3
	case ClassLikelyAIAgent:
		return 2
	case ClassScanner:
		return 1
	default:
		return 0
	}
}

// StageNames returns the stage labels in chain order.
func StageNames() []string {
	return append([]string(nil), stageNames[:]...)
}
