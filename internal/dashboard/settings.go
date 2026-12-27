package dashboard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/edgeview/edgeview/v3/internal/plugins"
	"github.com/edgeview/edgeview/v3/internal/siteprofile"
)

const settingsHeader = "X-EdgeView-Request"

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthenticated(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.settingsView(r))
	case http.MethodPut:
		if !settingsMutation(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		in := siteprofile.Current()
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		saved, err := siteprofile.Save(in)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, s.settingsPayload(r, saved))
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
	}
}

func (s *Server) handleSettingsLogo(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthenticated(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		data, mime, ok := siteprofile.Logo()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", mime)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	case http.MethodPost:
		if !settingsMutation(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 300<<10)
		if err := r.ParseMultipartForm(300 << 10); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_upload"})
			return
		}
		file, _, err := r.FormFile("logo")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing_logo"})
			return
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, 256<<10+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_upload"})
			return
		}
		saved, err := siteprofile.SaveLogo(data)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, s.settingsPayload(r, saved))
	case http.MethodDelete:
		if !settingsMutation(w, r) {
			return
		}
		saved, err := siteprofile.ClearLogo()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
			return
		}
		writeJSON(w, http.StatusOK, s.settingsPayload(r, saved))
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
	}
}

func (s *Server) handleSettingsLLMCheck(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthenticated(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if !settingsMutation(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var in struct {
		Provider string `json:"llm_provider"`
		Model    string `json:"llm_model"`
		Host     string `json:"llm_host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	in.Provider = strings.ToLower(strings.TrimSpace(in.Provider))
	in.Host = strings.TrimSpace(in.Host)
	if in.Provider != "ollama" && in.Provider != "openai" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "模型供应商只能是 ollama 或 openai"})
		return
	}
	if err := siteprofile.CheckHost(in.Host); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if in.Provider == "openai" {
		if plugins.LLMAPIKeyFromEnv() == "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "detail": "还没有配置 EDGEVIEW_LLM_API_KEY。密钥只从单独的 .env.llm 读取。"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "detail": "已检测到模型密钥。OpenAI 兼容接口会在联系页请求时实际调用。"})
		return
	}
	detail, models, err := probeOllama(in.Host)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "detail": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "detail": detail, "models": models})
}

func probeOllama(host string) (string, []string, error) {
	tags := ollamaTagsURL(host)
	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(tags)
	if err != nil {
		return "", nil, errString("连不上模型服务：" + err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, errString("模型服务返回 " + resp.Status)
	}
	var payload struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return "", nil, errString("模型服务返回了无法识别的内容")
	}
	names := make([]string, 0, len(payload.Models))
	for _, m := range payload.Models {
		if m.Name != "" {
			names = append(names, m.Name)
		}
	}
	return "Ollama 已连通", names, nil
}

func ollamaTagsURL(host string) string {
	if host == "" {
		host = "http://localhost:11434/api/chat"
	}
	u, err := url.Parse(host)
	if err != nil {
		return host
	}
	u.Path = "/api/tags"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

type errString string

func (e errString) Error() string { return string(e) }

func settingsMutation(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get(settingsHeader) != "1" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return false
	}
	return true
}

func (s *Server) settingsView(r *http.Request) map[string]any {
	return s.settingsPayload(r, siteprofile.Current())
}

func (s *Server) settingsPayload(r *http.Request, p siteprofile.Profile) map[string]any {
	out := map[string]any{
		"site_name":          p.SiteName,
		"tagline":            p.Tagline,
		"description":        p.Description,
		"about":              p.About,
		"footer":             p.Footer,
		"llm_provider":       p.LLMProvider,
		"llm_model":          p.LLMModel,
		"llm_host":           p.LLMHost,
		"tarpit_mode":        p.TarpitMode,
		"tarpit_max_sec":     p.TarpitMaxSec,
		"tarpit_drip":        p.TarpitDrip,
		"has_logo":           p.HasLogo,
		"saved":              p.Saved,
		"llm_key_configured": plugins.LLMAPIKeyFromEnv() != "",
	}
	for k, v := range s.accessView(clientHost(r)) {
		out[k] = v
	}
	return out
}

func (s *Server) handleSettingsPassword(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthenticated(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if !settingsMutation(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var in struct {
		Current string `json:"current"`
		Next    string `json:"next"`
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	if err := s.changePassword(in.Current, in.Next, in.Confirm); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSettingsAllowlist(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthenticated(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
		return
	}
	if !settingsMutation(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	var in struct {
		AllowedIPs []string `json:"allowed_ips"`
		Text       string   `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}
	entries := in.AllowedIPs
	if len(entries) == 0 && strings.TrimSpace(in.Text) != "" {
		entries = strings.FieldsFunc(in.Text, func(r rune) bool {
			return r == '\n' || r == ',' || r == ' ' || r == '\t'
		})
	}
	if err := s.changeAllowlist(entries, clientHost(r)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.accessView(clientHost(r)))
}

func (s *Server) handleSettingsAPIToken(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthenticated(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !settingsMutation(w, r) {
		return
	}
	switch r.Method {
	case http.MethodPost:
		tok, prefix, createdAt, err := s.generateAPIToken()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token_generation_failed"})
			return
		}
		out := s.accessView(clientHost(r))
		out["token"] = tok
		out["api_token_prefix"] = prefix
		out["api_token_created_at"] = createdAt
		writeJSON(w, http.StatusOK, out)
	case http.MethodDelete:
		if err := s.revokeAPIToken(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token_revoke_failed"})
			return
		}
		writeJSON(w, http.StatusOK, s.accessView(clientHost(r)))
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
	}
}
