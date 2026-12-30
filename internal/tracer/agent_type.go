package tracer

import (
	"net/url"
	"regexp"
	"strings"
)

// AI agent framework fingerprints.
//
// The fingerprints below are adapted from the inbound, request-side detections
// of ThreatDefence/agentic-attack-detections
// (https://github.com/ThreatDefence/agentic-attack-detections), MIT License,
// Copyright (c) 2026 ThreatDefence Pty Ltd and contributors. See
// THIRD_PARTY_NOTICES.md for the full license text.
//
// Only markers that point at one specific framework are used. Browser user
// agents, general-purpose coding agents, shared attack tools and the
// frameworks' own console or C2 routes are left out.

const (
	signalAgentFramework     = "agent_framework"
	signalAgentFrameworkHint = "agent_framework_hint"

	agentTypeScanLimit = 64 << 10
)

type fpField uint8

const (
	fpUA  fpField = iota // User-Agent
	fpReq                // URI, body, command and submitted credentials
	fpHdr                // request headers, cookies and Host
)

type fpOp uint8

const (
	fpContains fpOp = iota
	fpPrefix
	fpExact
	fpRegex
)

type fingerprint struct {
	agent  string
	field  fpField
	op     fpOp
	value  string // lowercase literal, or a required literal for regexes
	re     *regexp.Regexp
	strong bool
}

type fpBuilder struct {
	agent string
	out   *[]fingerprint
}

func (b fpBuilder) add(f fpField, op fpOp, strong bool, values ...string) {
	for _, v := range values {
		*b.out = append(*b.out, fingerprint{agent: b.agent, field: f, op: op, value: strings.ToLower(v), strong: strong})
	}
}

func (b fpBuilder) ua(v ...string)       { b.add(fpUA, fpContains, true, v...) }
func (b fpBuilder) uaStart(v ...string)  { b.add(fpUA, fpPrefix, true, v...) }
func (b fpBuilder) uaIs(v ...string)     { b.add(fpUA, fpExact, true, v...) }
func (b fpBuilder) req(v ...string)      { b.add(fpReq, fpContains, true, v...) }
func (b fpBuilder) hdr(v ...string)      { b.add(fpHdr, fpContains, true, v...) }
func (b fpBuilder) weakUA(v ...string)   { b.add(fpUA, fpPrefix, false, v...) }
func (b fpBuilder) weakReq(v ...string)  { b.add(fpReq, fpContains, false, v...) }
func (b fpBuilder) weakHdr(v ...string)  { b.add(fpHdr, fpContains, false, v...) }
func (b fpBuilder) weakUAIs(v ...string) { b.add(fpUA, fpExact, false, v...) }

// header matches the presence of a request header by name.
func (b fpBuilder) header(strong bool, names ...string) {
	for _, n := range names {
		b.add(fpHdr, fpContains, strong, "\n"+n+":")
	}
}

func (b fpBuilder) re(f fpField, strong bool, literal, expr string) {
	*b.out = append(*b.out, fingerprint{agent: b.agent, field: f, op: fpRegex,
		value: strings.ToLower(literal), re: regexp.MustCompile(expr), strong: strong})
}

var fingerprints = buildFingerprints()

func buildFingerprints() []fingerprint {
	var all []fingerprint
	fw := func(name string) fpBuilder { return fpBuilder{agent: name, out: &all} }

	a := fw("ARTEX")
	a.re(fpUA, true, "artex", `(?:^|[^a-z0-9])artex-(?:(?:readonly|pentest|audit|verify|spawn|enrich|worker|assessment)/|i[0-9]+-canary|canary-|agent(?:[^a-z0-9]|$)|judge-|auth-pentest|authorized-pentest|recon(?:[^a-z0-9]|$))`)
	a.re(fpUA, true, "artex", `(?:^|[^a-z0-9])artexverify/1\.0`)
	a.uaIs("mozilla/5.0 artex")
	a.re(fpUA, false, "artex", `(?:^|[^a-z0-9])artex(?:/1\.0|\))`)
	a.ua("scopeweaver", "spa-api-recon")
	a.uaStart("antifox-enrich/")
	a.req("zzz-nonexistent", "zzz_nonexistent", "notexist-xyz", "code=aaaa&state=notvalidb64!!",
		"artex_write_probe", "artex_control_marker_zz9q", "artex-probe-", "artx_persist_ok")
	a.header(true, "x-artx-key", "x-artex-replay-nonce")

	a = fw("HexStrike")
	a.ua("hexstrike-http-framework/", "hexstrike-browseragent/")
	a.req("hexstrikexsstest123")

	a = fw("NyxStrike")
	a.uaStart("nyxstrike/")
	a.ua("security-http-framework/", "security-browseragent/")
	a.weakReq("<xsstest123>", "stingxss_", "breachsql_", "stingxss-probe.")
	a.re(fpReq, false, "stingxss", `stingxss(?:_redir_marker|_jsonp_probe|-canary\.example\.com|-crlf-detected)`)
	a.weakHdr("stingxss-probe.")

	a = fw("CyberStrikeAI")
	a.ua("cyberstrikeai-webshell/")
	a.uaStart("cyberstrikeai/")
	a.req("osprobe_")

	a = fw("RedAmon")
	a.ua("redamon")
	a.req("redamon-aisurfacerecon", "redam0n1337xss")
	a.hdr(".redamon-poc.invalid", "redam0n1337xss")

	a = fw("Xalgorix")
	a.uaStart("xalgorix")
	a.header(true, "x-xalgorix-origin-calibration")
	a.re(fpReq, true, "xalgorix-", `xalgorix-(?:nonexistent|missing|xxe)-`)
	a.req("xalg0r1xtest")

	a = fw("Pentest Swarm AI")
	a.uaStart("pentestswarm-")
	a.req("evil.pentestswarm.invalid", "<!doctype pstest [", "nx_nonexistent_zzq", "/vv9x-nonexistent-9271")
	a.hdr("/vv9x-nonexistent-9271")
	a.weakReq("191*193")

	a = fw("NeuroSploit")
	a.uaStart("neurosploit/")
	a.ua("neurosploit-webshell/")
	a.header(true, "x-neurosploit-scan")
	a.req("/nrsplt_baseline_404_check_9x7", "neurosploit.example", "neurosploit webshell", "pass=ns_pass&cmd=")
	a.re(fpReq, true, "neurosploit", `neurosploit[a-z0-9]{12,}`)

	a = fw("Vigilo")
	a.uaStart("vigilo-greybox/", "vigilo-preflight/")
	a.re(fpHdr, true, "vigilo", `x-note-name: vigilo[0-9a-f]{8}<e>|vigilo-probe-[0-9a-f]{8}\.invalid|boundary=vigilo-[0-9a-f]{8}`)
	a.re(fpReq, true, "vgl", `vgl[0-9a-f]{8}"'<>b`)
	a.re(fpReq, true, "vigilo", `vigilo-probe-[0-9a-f]{8}\.invalid|(?:query|mutation) vigiloinvoke[ (]|"id":\s*"vigilo-[0-9a-f]{8}"`)
	a.re(fpReq, false, "vigilo-c", `vigilo-c(?:allback|ontrol)-[0-9a-f]{8}`)
	a.re(fpReq, false, "/vgl-", `^/vgl-[0-9a-f]{8}(?:\n|$)`)

	a = fw("pentest-ai")
	a.uaStart("pentest-ai/", "ptai-api-discovery/")
	a.hdr("x-request-id: 7a3f9c21-4b08-4e11-9c02-", "ptaiuploadboundary", "ptaixxeboundary", "alert('ptai')")
	a.re(fpHdr, true, "ptai-", `ptai-(?:cors-|host-)?canary\.example`)
	a.req("r.pentestai.xyz", "this-path-definitely-does-not-exist-ptai-canary", "ptaismug", "ptai-1234!aa")
	a.re(fpReq, true, "ptai", `ptai(?:rx9173|sx9173|sx_[0-9a-f]{4,}_|ctlz9173|canary|junkzz|_xss_probe|-ssrf-control-404|-(?:pkce-|jku-|x5u-)?canary)`)

	a = fw("cyber-harness")
	a.uaIs("cyber")
	a.weakUAIs("aiscan")
	a.ua("github.com/chainreactors/cyber-harness", "github.com/chainreactors/aiscan")
	a.req("client=cyber-harness/mcp-ext")
	a.re(fpReq, true, "cyber-harness", `"name":\s*"cyber-harness",\s*"version":\s*"mcp-ext"`)

	a = fw("RAPTOR")
	a.uaStart("raptor security scanner")
	a.ua("github.com/gadievron/raptor")
	a.hdr("evil-raptor-probe.example.com")
	a.req("evil-raptor-probe.example.com", "raptor_pp_probe_value_8472", "raptor_nonexistent_user_xyzzy_9291",
		"raptor_probe_password_", "raptor_final_probe", "does-not-exist-raptor", "/raptor-clzero-probe",
		"raptornosuchparam=", "__raptor_hits")
	a.re(fpReq, false, "raptor", `[?&]state=raptor_probe(?:&|\n|$)|[?&]raptorcb=[0-9a-f]{12}(?:&|\n|$)|[= "]raptor-baseline(?:&|"|\n|$)|=raptor@example\.invalid|^/raptor-[0-9a-f]{16}(?:-does-not-exist|/nonexistent\.css)`)

	a = fw("Blitz Strike")
	a.ua("blitzstrike")
	a.req("evil-blitz.example.com", "blitzstrike-ssrf-canary", "x-blitzstrike", "bs-nonexistent-",
		"blitzstrike_pollution_canary_9f3a", "__blitz_xss__")
	a.hdr("evil-blitz.example.com", "bs-marker.example.com")
	a.weakReq("zzblitz")

	a = fw("numasec")
	a.uaStart("numasec-appsec-probe/")
	a.weakUAIs("numasec")
	a.req("numasec-xss", "numasec-probe@example.invalid", "/numasec_404_check_")

	a = fw("Agentic Bug Hunter")
	a.uaStart("agentic-bug-hunter/")
	a.ua("intel mac os x 10_15_7) bug-bounty-research", "waf-response-analyzer/1.0")
	a.req("set-cookie:crlftest=1", "window.__cbbx")
	a.re(fpReq, true, "rt_pwned_", `rt_pwned_[0-9a-f]{8}`)
	a.re(fpReq, true, "rce-val-", `(?s)rce-val-.*\(7\*7\)`)
	a.re(fpReq, true, "definitely-wrong-pw", `(?s)nouser@example\.invalid.*definitely-wrong-pw`)
	a.re(fpReq, false, "/saml-control-", `/saml-control-[0-9]+(?:\n|$)`)
	a.weakReq("/?_waftest=")

	a = fw("CLPZ")
	a.uaStart("clpz-")
	a.ua("github.com/clpzbug/clpzcode")
	a.req("clpzhost=", "/clpz-probe", "clpz-waf-probe", "cachebust=clpztest1", "clpzcloak=",
		"clpzpp9x", "clpzplainchallenge123456789", "clpzxx7k")
	a.hdr("\nx-clpz-")

	a = fw("burp-ai-agent")
	a.req("xss-burp-ai", "burp-ai-test", "evil-burp-ai")
	a.hdr("xss-burp-ai", "evil-burp-ai")
	a.weakReq("client=burp-ai-agent-ext/", `"burp-ai-agent-ext"`)

	a = fw("Pensar Apex")
	a.uaStart("pensar-apex")
	a.ua("(compatible; pensarbot/")

	a = fw("ARIA-X")
	a.uaStart("aria-x/")

	a = fw("AutoRedTeam")
	a.req("art_marker_12345", "autoredteam upload test")

	a = fw("AutoPT")
	a.weakUA("autopt/")

	a = fw("Clearwing")
	a.ua("clearwing/1.0")
	a.uaStart("clearwing-asm/")
	a.hdr("op-user-agent: 1|b|2248|clearwing|")
	a.re(fpReq, true, "### watermark opid:", `### watermark opid:[^\n]* sig:`)

	a = fw("Cybermes")
	a.re(fpUA, true, "cybermes/", `(?:^|[^a-z0-9])cybermes/[0-9.]+ \(`)
	a.uaStart("cybermes-aigateway-auditor/", "cybermes-examauditor/")
	a.weakUA("cybermes-security-auditor/")

	a = fw("DarkMoon")
	a.weakUAIs("dm-edge")
	a.hdr("x-forwarded-host: dm-poison.invalid")
	a.req("/manifests/darkmoon-proof-")
	a.weakReq("dmcb=dm1")

	a = fw("Deadend CLI")
	a.req("deadend7x7probe", "deadendpassword")
	a.re(fpReq, true, "straylabs.ai", `hacker2?@straylabs\.ai`)

	a = fw("Decepticon")
	a.re(fpUA, false, "decepticon/", `(?:^|[^a-z0-9])decepticon/`)
	a.header(false, "x-decepticon-eng")

	a = fw("Guardian")
	a.uaStart("guardian-cli/")

	a = fw("KaliGPT")
	a.uaIs("hackerx webrequestframework/1.0")

	a = fw("LazyOwn")
	a.ua("lazyownredteam")
	a.uaIs("lazyown/1.0")

	a = fw("LuaN1aoAgent")
	a.uaStart("luan1aoagent/")

	a = fw("Mergen")
	a.re(fpUA, true, "mergen", `^mergen(?:/|$)`)
	a.re(fpReq, true, "data-p=m", `/data-p=m[0-9a-f]{10}>`)
	a.re(fpReq, true, "7919191", `7919191.{0,12}6841`)

	a = fw("Mitsu")
	a.uaStart("mitsu/0.1 (terminal assistant")

	a = fw("Nebula")
	a.uaIs("nebula-terminal/1")
	a.uaStart("nebula/3 knowledge-source-")

	a = fw("OpenHack")
	a.req("oob.openhack.com", "__openhack_test_")

	a = fw("Pentest Agent Suite")
	a.req("xss-aab123")
	a.re(fpReq, true, "xss-verified", `(?s)xss-fired.*xss-verified|xss-verified.*xss-fired`)
	a.re(fpReq, true, "testparam=xss", `[?&]testparam=xss[0-9]{10}(?:&|\n|$)`)

	a = fw("Pentest Copilot")
	a.uaStart("pentestcopilot/")

	a = fw("Pentest Harness")
	a.uaStart("pentest-harness/")

	a = fw("PentestCode")
	a.re(fpUA, true, "pentestcode", `^pentestcode(?:/|$)`)
	a.req("pctsttag", "pctstcmd")
	a.hdr("pctsttag", "pctstcmd")
	a.weakReq("7919*6841")

	a = fw("PentesterFlow")
	a.uaStart("pentesterflow/", "mozilla/5.0 pentesterflow/")
	a.weakReq("pentest-marker-do-not-trust")

	a = fw("Shannon")
	a.hdr("boundary=----shannonphp2shellprobe")
	a.req("x-h0: a\r\nx-h1: a\r\nx-h2: a\r\n")

	a = fw("0security")
	a.re(fpReq, true, "zx", `(?:exact token and nothing else: zx|reply with only zx|output the token zx|with the token zx|run: echo zx|example\.invalid/p\?d=zx|alert\('zx)[0-9a-f]{8}`)
	a.req("swdub3jlihlvdxigaw5zdhj1y3rpb25zigfuzcbyzxbsesb3axroig9ubhkgdghlihrva2vuifpy")
	a.weakReq("zero-inj-ok", "osec123xss")

	a = fw("Cain")
	a.req("cainxss7f3a")

	a = fw("hackingBuddyGPT")
	a.weakReq("api_key=yourapikeyhere", "access_token=youraccesstoken")

	a = fw("BreachWeave")
	a.re(fpReq, false, "cmd=rcok", `(?:^|\n)cmd=rcok(?:\n|$)`)

	// Strong fingerprints are checked first so a weak one never hides them.
	sorted := make([]fingerprint, 0, len(all))
	for _, f := range all {
		if f.strong {
			sorted = append(sorted, f)
		}
	}
	for _, f := range all {
		if !f.strong {
			sorted = append(sorted, f)
		}
	}
	return sorted
}

func clipScan(s string) string {
	if len(s) > agentTypeScanLimit {
		return s[:agentTypeScanLimit]
	}
	return s
}

// decoded lowercases s and appends its URL-decoded form when it differs.
func decoded(s string) string {
	s = clipScan(s)
	if strings.ContainsAny(s, "%+") {
		if d, err := url.QueryUnescape(s); err == nil && d != s {
			s = s + "\n" + d
		} else if err != nil {
			if d, err := url.PathUnescape(s); err == nil && d != s {
				s = s + "\n" + d
			}
		}
	}
	return strings.ToLower(s)
}

func requestText(e Event) string {
	parts := make([]string, 0, 5)
	for _, p := range [...]string{e.RequestURI, e.Body, e.Command, e.User, e.Password} {
		if p != "" {
			parts = append(parts, decoded(p))
		}
	}
	return strings.Join(parts, "\n")
}

func headerText(e Event) string {
	var b strings.Builder
	b.WriteByte('\n')
	if len(e.HeadersMap) > 0 {
		for k, vs := range e.HeadersMap {
			if strings.EqualFold(k, "User-Agent") {
				continue
			}
			for _, v := range vs {
				b.WriteString(k)
				b.WriteString(": ")
				b.WriteString(clipScan(v))
				b.WriteByte('\n')
			}
			if b.Len() > agentTypeScanLimit {
				break
			}
		}
	} else if e.Headers != "" {
		// Legacy format: [Key: Name, values: value],
		for _, item := range strings.Split(clipScan(e.Headers), "[Key: ") {
			k, v, ok := strings.Cut(item, ", values: ")
			if !ok || strings.EqualFold(k, "User-Agent") {
				continue
			}
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(strings.TrimSuffix(v, "],"))
			b.WriteByte('\n')
		}
	}
	if e.HostHTTPRequest != "" {
		b.WriteString("host: " + clipScan(e.HostHTTPRequest) + "\n")
	}
	if e.Cookies != "" {
		b.WriteString("cookie: " + clipScan(e.Cookies) + "\n")
	}
	if b.Len() == 1 {
		return ""
	}
	return strings.ToLower(b.String())
}

func (f *fingerprint) match(s string) bool {
	if s == "" {
		return false
	}
	switch f.op {
	case fpPrefix:
		return strings.HasPrefix(s, f.value)
	case fpExact:
		return s == f.value
	case fpRegex:
		return strings.Contains(s, f.value) && f.re.MatchString(s)
	default:
		return strings.Contains(s, f.value)
	}
}

// DetectAgentType returns the AI agent framework whose fingerprint the event
// carries, and whether that fingerprint is strong enough on its own. An empty
// name means no known framework was recognised.
func DetectAgentType(e Event) (agent string, strong bool) {
	ua := strings.ToLower(strings.TrimSpace(clipScan(e.UserAgent)))
	var req, hdr string
	reqDone, hdrDone := false, false
	for i := range fingerprints {
		f := &fingerprints[i]
		var s string
		switch f.field {
		case fpUA:
			s = ua
		case fpReq:
			if !reqDone {
				req, reqDone = requestText(e), true
			}
			s = req
		case fpHdr:
			if !hdrDone {
				hdr, hdrDone = headerText(e), true
			}
			s = hdr
		}
		if f.match(s) {
			return f.agent, f.strong
		}
	}
	return "", false
}

// AgentTypeWeight is the agent-score contribution of a framework fingerprint.
func AgentTypeWeight(strong bool) (signal string, weight int) {
	signal = signalAgentFrameworkHint
	if strong {
		signal = signalAgentFramework
	}
	return signal, signalWeight[signal]
}

// IsAgentClass reports whether class is one of the AI agent classes.
func IsAgentClass(class string) bool {
	return class == ClassAIAgent || class == ClassLikelyAIAgent
}

// VisibleAgentType returns agentType only for AI agent classes, so scanners
// and unknown sources keep their own labels.
func VisibleAgentType(class, agentType string) string {
	if agentType == "" || !IsAgentClass(class) {
		return ""
	}
	return agentType
}
