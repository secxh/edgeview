// Package siteprofile stores operator customizations for the decoy website and
// the model endpoint. Configurations are mounted read-only, so the live values
// live under the writable state directory and are applied when a response or a
// model call is built.
package siteprofile

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

const (
	DefaultSiteName     = "Ship It"
	DefaultTagline      = "CI/CD Field Notes"
	DefaultDescription  = "Practical notes on continuous integration, delivery, and cloud infrastructure."
	DefaultAbout        = "Ship It is the field notebook of a small platform team. We write about the things we actually run every day: continuous integration and delivery, containers, Kubernetes, and the monitoring that keeps it all honest."
	DefaultFooter       = "Field notes from a small platform team shipping containers, pipelines and clusters every day."
	DefaultProvider     = "ollama"
	DefaultModel        = "llama3.2:1b"
	DefaultHost         = "http://172.17.0.1:11434/api/chat"
	TarpitOff           = "off"
	TarpitStandard      = "standard"
	TarpitAggressive    = "aggressive"
	DefaultTarpitMode   = TarpitStandard
	DefaultTarpitMaxSec = 15
	DefaultTarpitDrip   = true

	maxLogoBytes = 256 << 10
)

// defaultLogoSVG is the inline mark shipped on the WordPress chrome. A custom
// logo replaces this exact markup so every page picks up the new image.
const defaultLogoSVG = `<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 40 40" role="img" aria-label="Ship It"><rect width="40" height="40" rx="8" fill="#0969da"/><text x="20" y="27" font-family="Arial, sans-serif" font-size="22" font-weight="700" fill="#ffffff" text-anchor="middle">S</text></svg>`

const aboutLead = "Ship It is the field notebook of a small platform team. We write about the\n            things we actually run every day: continuous integration and delivery, containers,\n            Kubernetes, and the monitoring that keeps it all honest."

// Profile is the operator-facing site and model configuration.
type Profile struct {
	SiteName     string `json:"site_name"`
	Tagline      string `json:"tagline"`
	Description  string `json:"description"`
	About        string `json:"about"`
	Footer       string `json:"footer"`
	Author       string `json:"author,omitempty"`
	Posts        []Post `json:"posts,omitempty"`
	LLMProvider  string `json:"llm_provider"`
	LLMModel     string `json:"llm_model"`
	LLMHost      string `json:"llm_host"`
	TarpitMode   string `json:"tarpit_mode"`
	TarpitMaxSec int    `json:"tarpit_max_sec"`
	TarpitDrip   bool   `json:"tarpit_drip"`
	HasLogo      bool   `json:"has_logo"`
	LogoMIME     string `json:"logo_mime,omitempty"`
	Saved        bool   `json:"saved"`
}

var (
	mu     sync.RWMutex
	cached *snapshot
)

type snapshot struct {
	profile Profile
	logo    []byte
	mime    string
}

// Dir returns the writable directory used for the profile and logo.
func Dir() string {
	if v := strings.TrimSpace(os.Getenv("EDGEVIEW_STATE_DIR")); v != "" {
		return v
	}
	if st, err := os.Stat("/state"); err == nil && st.IsDir() {
		return "/state"
	}
	return "state"
}

func profilePath() string { return filepath.Join(Dir(), "site-profile.json") }
func logoPath() string    { return filepath.Join(Dir(), "site-logo") }

// Defaults returns the shipped decoy identity and model settings.
func Defaults() Profile {
	return Profile{
		SiteName:     DefaultSiteName,
		Tagline:      DefaultTagline,
		Description:  DefaultDescription,
		About:        DefaultAbout,
		Footer:       DefaultFooter,
		LLMProvider:  DefaultProvider,
		LLMModel:     DefaultModel,
		LLMHost:      DefaultHost,
		TarpitMode:   DefaultTarpitMode,
		TarpitMaxSec: DefaultTarpitMaxSec,
		TarpitDrip:   DefaultTarpitDrip,
	}
}

// Current returns the saved profile, or the shipped defaults when nothing has
// been saved yet.
func Current() Profile {
	return load().profile
}

// Logo returns the custom logo bytes when one has been uploaded.
func Logo() (data []byte, mime string, ok bool) {
	s := load()
	if len(s.logo) == 0 || s.mime == "" {
		return nil, "", false
	}
	return append([]byte(nil), s.logo...), s.mime, true
}

func load() snapshot {
	mu.RLock()
	if cached != nil {
		s := *cached
		mu.RUnlock()
		return s
	}
	mu.RUnlock()

	mu.Lock()
	defer mu.Unlock()
	if cached != nil {
		return *cached
	}
	s := readDisk()
	cached = &s
	return s
}

func readDisk() snapshot {
	p := Defaults()
	raw, err := os.ReadFile(profilePath())
	if err == nil {
		stored := Defaults()
		if json.Unmarshal(raw, &stored) == nil {
			p = merge(stored)
			p.Saved = true
		}
	}
	s := snapshot{profile: p}
	if p.HasLogo {
		if b, err := os.ReadFile(logoPath()); err == nil && len(b) > 0 {
			s.logo = b
			s.mime = p.LogoMIME
		} else {
			s.profile.HasLogo = false
			s.profile.LogoMIME = ""
		}
	}
	return s
}

func merge(in Profile) Profile {
	out := Defaults()
	if strings.TrimSpace(in.SiteName) != "" {
		out.SiteName = in.SiteName
	}
	if strings.TrimSpace(in.Tagline) != "" {
		out.Tagline = in.Tagline
	}
	if strings.TrimSpace(in.Description) != "" {
		out.Description = in.Description
	}
	if strings.TrimSpace(in.About) != "" {
		out.About = in.About
	}
	if strings.TrimSpace(in.Footer) != "" {
		out.Footer = in.Footer
	}
	if strings.TrimSpace(in.LLMProvider) != "" {
		out.LLMProvider = in.LLMProvider
	}
	if strings.TrimSpace(in.LLMModel) != "" {
		out.LLMModel = in.LLMModel
	}
	if strings.TrimSpace(in.LLMHost) != "" {
		out.LLMHost = in.LLMHost
	}
	if mode := strings.ToLower(strings.TrimSpace(in.TarpitMode)); mode == TarpitOff || mode == TarpitStandard || mode == TarpitAggressive {
		out.TarpitMode = mode
	}
	if in.TarpitMaxSec >= 1 && in.TarpitMaxSec <= 30 {
		out.TarpitMaxSec = in.TarpitMaxSec
	}
	out.TarpitDrip = in.TarpitDrip
	out.HasLogo = in.HasLogo
	out.LogoMIME = in.LogoMIME
	return out
}

// Save validates and persists the text and model fields. The logo is unchanged.
func Save(in Profile) (Profile, error) {
	clean, err := Validate(in)
	if err != nil {
		return Profile{}, err
	}
	mu.Lock()
	defer mu.Unlock()
	cur := readDisk()
	clean.HasLogo = cur.profile.HasLogo
	clean.LogoMIME = cur.profile.LogoMIME
	clean.Saved = true
	if err := writeProfile(clean); err != nil {
		return Profile{}, err
	}
	cached = &snapshot{profile: clean, logo: cur.logo, mime: cur.mime}
	return clean, nil
}

// SaveLogo stores a custom logo after checking type and size.
func SaveLogo(data []byte) (Profile, error) {
	mime, err := detectLogo(data)
	if err != nil {
		return Profile{}, err
	}
	mu.Lock()
	defer mu.Unlock()
	if err := os.MkdirAll(Dir(), 0o755); err != nil {
		return Profile{}, err
	}
	if err := os.WriteFile(logoPath(), data, 0o644); err != nil {
		return Profile{}, err
	}
	cur := readDisk()
	cur.profile.HasLogo = true
	cur.profile.LogoMIME = mime
	cur.profile.Saved = true
	if err := writeProfile(cur.profile); err != nil {
		return Profile{}, err
	}
	cached = &snapshot{profile: cur.profile, logo: append([]byte(nil), data...), mime: mime}
	return cur.profile, nil
}

// ClearLogo restores the shipped mark.
func ClearLogo() (Profile, error) {
	mu.Lock()
	defer mu.Unlock()
	_ = os.Remove(logoPath())
	cur := readDisk()
	cur.profile.HasLogo = false
	cur.profile.LogoMIME = ""
	if cur.profile.Saved || fileExists(profilePath()) {
		cur.profile.Saved = true
		if err := writeProfile(cur.profile); err != nil {
			return Profile{}, err
		}
	}
	cached = &snapshot{profile: cur.profile}
	return cur.profile, nil
}

func writeProfile(p Profile) error {
	if err := os.MkdirAll(Dir(), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := profilePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, profilePath())
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Validate normalizes and checks an operator-supplied profile.
func Validate(in Profile) (Profile, error) {
	mode := strings.ToLower(strings.TrimSpace(in.TarpitMode))
	if mode == "" {
		mode = DefaultTarpitMode
	}
	maxSec := in.TarpitMaxSec
	if maxSec == 0 {
		maxSec = DefaultTarpitMaxSec
	}
	out := Profile{
		SiteName:     strings.TrimSpace(in.SiteName),
		Tagline:      strings.TrimSpace(in.Tagline),
		Description:  strings.TrimSpace(in.Description),
		About:        strings.TrimSpace(in.About),
		Footer:       strings.TrimSpace(in.Footer),
		LLMProvider:  strings.ToLower(strings.TrimSpace(in.LLMProvider)),
		LLMModel:     strings.TrimSpace(in.LLMModel),
		LLMHost:      strings.TrimSpace(in.LLMHost),
		TarpitMode:   mode,
		TarpitMaxSec: maxSec,
		TarpitDrip:   in.TarpitDrip,
	}
	if err := checkText("站点名称", out.SiteName, 1, 80); err != nil {
		return Profile{}, err
	}
	if err := checkText("副标题", out.Tagline, 1, 120); err != nil {
		return Profile{}, err
	}
	if err := checkText("站点简介", out.Description, 1, 300); err != nil {
		return Profile{}, err
	}
	if err := checkText("关于正文", out.About, 1, 2000); err != nil {
		return Profile{}, err
	}
	if err := checkText("页脚说明", out.Footer, 1, 300); err != nil {
		return Profile{}, err
	}
	if out.LLMProvider != "ollama" && out.LLMProvider != "openai" {
		return Profile{}, errors.New("模型供应商只能是 ollama 或 openai")
	}
	if err := checkText("模型名称", out.LLMModel, 1, 80); err != nil {
		return Profile{}, err
	}
	if err := CheckHost(out.LLMHost); err != nil {
		return Profile{}, err
	}
	if out.TarpitMode != TarpitOff && out.TarpitMode != TarpitStandard && out.TarpitMode != TarpitAggressive {
		return Profile{}, errors.New("迟滞策略只能是 off、standard 或 aggressive")
	}
	if out.TarpitMaxSec < 1 || out.TarpitMaxSec > 30 {
		return Profile{}, errors.New("单次最大迟滞上限需要在 1 到 30 秒之间")
	}
	return out, nil
}

func checkText(label, value string, min, max int) error {
	n := utf8.RuneCountInString(value)
	if n < min || n > max {
		return fmt.Errorf("%s长度需要在 %d 到 %d 个字符之间", label, min, max)
	}
	for _, r := range value {
		if r == '<' || r == '>' || unicode.IsControl(r) {
			return fmt.Errorf("%s不能包含标记或控制字符", label)
		}
	}
	return nil
}

// CheckHost accepts an http(s) model endpoint and rejects link-local and
// metadata destinations. An empty host means "use the provider default".
func CheckHost(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("模型地址需要是完整的 http 或 https URL")
	}
	host := strings.ToLower(u.Hostname())
	if host == "metadata.google.internal" || host == "metadata" {
		return errors.New("模型地址不能指向云主机元数据服务")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return errors.New("模型地址不能使用该网络位置")
		}
	}
	return nil
}

func detectLogo(data []byte) (string, error) {
	if len(data) == 0 || len(data) > maxLogoBytes {
		return "", errors.New("标志文件需要小于 256 KB")
	}
	switch {
	case len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n":
		return "image/png", nil
	case len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
		return "image/jpeg", nil
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return "image/webp", nil
	default:
		return "", errors.New("标志只支持 PNG、JPEG 或 WebP")
	}
}

// ApplyHTTP rewrites a decoy response so the configured identity, copy and logo
// appear on the page the visitor receives.
func ApplyHTTP(path string, headers []string, body string) ([]string, string) {
	p := Current()
	if data, mime, ok := Logo(); ok && isFavicon(path) {
		headers = setHeader(headers, "Content-Type", mime)
		headers = setHeader(headers, "Cache-Control", "no-cache")
		return headers, string(data)
	}
	body = applyBody(p, body)
	return headers, body
}

func isFavicon(path string) bool {
	path = strings.SplitN(path, "?", 2)[0]
	return path == "/favicon.ico"
}

func applyBody(p Profile, body string) string {
	if data, mime, ok := Logo(); ok && strings.Contains(body, defaultLogoSVG) {
		img := fmt.Sprintf(`<img src="/favicon.ico" alt="%s" width="40" height="40" style="width:40px;height:40px;border-radius:8px;display:block;object-fit:cover">`, html.EscapeString(p.SiteName))
		body = strings.ReplaceAll(body, defaultLogoSVG, img)
		_ = mime
		_ = data
	}
	body = strings.ReplaceAll(body, aboutLead, html.EscapeString(p.About))
	body = strings.ReplaceAll(body, DefaultAbout, html.EscapeString(p.About))
	body = strings.ReplaceAll(body, DefaultFooter, html.EscapeString(p.Footer))
	body = strings.ReplaceAll(body, DefaultDescription, html.EscapeString(p.Description))
	body = strings.ReplaceAll(body, DefaultTagline, html.EscapeString(p.Tagline))
	body = strings.ReplaceAll(body, DefaultSiteName, html.EscapeString(p.SiteName))
	if strings.Contains(body, ".custom-logo-link svg") && !strings.Contains(body, ".custom-logo-link img") {
		body += "\n.custom-logo-link img{width:40px;height:40px;border-radius:8px;display:block;object-fit:cover}\n"
	}
	return body
}

func setHeader(headers []string, key, value string) []string {
	prefix := strings.ToLower(key) + ":"
	out := make([]string, 0, len(headers)+1)
	replaced := false
	for _, h := range headers {
		if strings.HasPrefix(strings.ToLower(h), prefix) {
			if !replaced {
				out = append(out, key+": "+value)
				replaced = true
			}
			continue
		}
		out = append(out, h)
	}
	if !replaced {
		out = append(out, key+": "+value)
	}
	return out
}

// ApplyLLM overlays saved model settings onto a plugin config. Until the
// operator saves the settings page, the service YAML remains in force.
func ApplyLLM(cfg plugin.Config) plugin.Config {
	p := Current()
	if p.Saved {
		if p.LLMProvider != "" {
			cfg.LLMProvider = p.LLMProvider
		}
		if p.LLMModel != "" {
			cfg.LLMModel = p.LLMModel
		}
		cfg.Host = p.LLMHost
	}
	cfg.Prompt = rewritePrompt(cfg.Prompt, p)
	return cfg
}

func rewritePrompt(prompt string, p Profile) string {
	if prompt == "" {
		return prompt
	}
	prompt = strings.ReplaceAll(prompt, DefaultSiteName+" - "+DefaultTagline, p.SiteName+" - "+p.Tagline)
	prompt = strings.ReplaceAll(prompt, DefaultSiteName, p.SiteName)
	return prompt
}

// ResetCache drops the in-memory copy. Tests use it after changing the state dir.
func ResetCache() {
	mu.Lock()
	cached = nil
	mu.Unlock()
}
