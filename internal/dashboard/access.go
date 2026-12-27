package dashboard

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/edgeview/edgeview/v3/internal/siteprofile"
	"golang.org/x/crypto/bcrypt"
)

type accessFile struct {
	PasswordHash      string   `json:"password_hash,omitempty"`
	AllowedIPs        []string `json:"allowed_ips,omitempty"`
	APITokenHash      string   `json:"api_token_hash,omitempty"`
	APITokenPrefix    string   `json:"api_token_prefix,omitempty"`
	APITokenCreatedAt string   `json:"api_token_created_at,omitempty"`
}

func accessPath() string { return filepath.Join(siteprofile.Dir(), "dashboard-access.json") }

func parseAllowed(raw []string) ([]*net.IPNet, []string, error) {
	var nets []*net.IPNet
	var normalized []string
	seen := map[string]bool{}
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			ip := net.ParseIP(item)
			if ip == nil {
				return nil, nil, fmt.Errorf("无法识别的地址 %q", item)
			}
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			item = fmt.Sprintf("%s/%d", ip.String(), bits)
		}
		_, n, err := net.ParseCIDR(item)
		if err != nil {
			return nil, nil, fmt.Errorf("无法识别的地址 %q", item)
		}
		canon := n.String()
		if seen[canon] {
			continue
		}
		seen[canon] = true
		nets = append(nets, n)
		normalized = append(normalized, canon)
	}
	return nets, normalized, nil
}

func (s *Server) loadAccess() {
	raw, err := os.ReadFile(accessPath())
	if err != nil {
		return
	}
	var stored accessFile
	if json.Unmarshal(raw, &stored) != nil {
		return
	}
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	if stored.PasswordHash != "" {
		s.passHash = stored.PasswordHash
	}
	if stored.APITokenHash != "" {
		s.apiTokenHash = stored.APITokenHash
		s.apiTokenPrefix = stored.APITokenPrefix
		s.apiTokenCreatedAt = stored.APITokenCreatedAt
	}
	if len(stored.AllowedIPs) > 0 {
		if nets, normalized, err := parseAllowed(stored.AllowedIPs); err == nil && len(nets) > 0 {
			s.allowedNets = nets
			s.allowedIPs = normalized
		}
	}
}

func hashAPIToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func (s *Server) loadEnvAPIToken() {
	if tok := strings.TrimSpace(os.Getenv("EDGEVIEW_DASHBOARD_API_TOKEN")); tok != "" {
		s.accessMu.Lock()
		s.envAPITokenHash = hashAPIToken(tok)
		s.accessMu.Unlock()
	}
}

func (s *Server) saveAccessLocked() error {
	if err := os.MkdirAll(siteprofile.Dir(), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(accessFile{
		PasswordHash:      s.passHash,
		AllowedIPs:        s.allowedIPs,
		APITokenHash:      s.apiTokenHash,
		APITokenPrefix:    s.apiTokenPrefix,
		APITokenCreatedAt: s.apiTokenCreatedAt,
	}, "", "  ")
	if err != nil {
		return err
	}
	tmp := accessPath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, accessPath())
}

func (s *Server) accessView(clientIP string) map[string]any {
	s.accessMu.RLock()
	defer s.accessMu.RUnlock()
	ips := append([]string(nil), s.allowedIPs...)
	return map[string]any{
		"username":             s.username,
		"allowed_ips":          ips,
		"client_ip":            clientIP,
		"password_changed":     s.passHash != "",
		"api_token_configured": s.apiTokenHash != "" || s.envAPITokenHash != "",
		"api_token_env":        s.envAPITokenHash != "",
		"api_token_prefix":     s.apiTokenPrefix,
		"api_token_created_at": s.apiTokenCreatedAt,
	}
}

func (s *Server) generateAPIToken() (token, prefix, createdAt string, err error) {
	var raw [32]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return "", "", "", err
	}
	hexStr := hex.EncodeToString(raw[:])
	token = "evk_" + hexStr
	prefix = token[:12] + "..." + token[len(token)-4:]
	createdAt = time.Now().UTC().Format(time.RFC3339)

	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	s.apiTokenHash = hashAPIToken(token)
	s.apiTokenPrefix = prefix
	s.apiTokenCreatedAt = createdAt
	if err = s.saveAccessLocked(); err != nil {
		return "", "", "", err
	}
	return token, prefix, createdAt, nil
}

func (s *Server) revokeAPIToken() error {
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	s.apiTokenHash = ""
	s.apiTokenPrefix = ""
	s.apiTokenCreatedAt = ""
	return s.saveAccessLocked()
}

// extractAPIToken reads a standard API credential from Authorization: Bearer
// or X-API-Key headers (never query strings, to keep secrets out of logs).
func extractAPIToken(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		parts := strings.SplitN(auth, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			if tok := strings.TrimSpace(parts[1]); tok != "" {
				return tok
			}
		}
	}
	if key := strings.TrimSpace(r.Header.Get("X-API-Key")); key != "" {
		return key
	}
	return ""
}

func (s *Server) isAPITokenValid(r *http.Request) bool {
	tok := extractAPIToken(r)
	if tok == "" {
		return false
	}
	got := hashAPIToken(tok)
	s.accessMu.RLock()
	stored := s.apiTokenHash
	envHash := s.envAPITokenHash
	s.accessMu.RUnlock()
	if stored != "" && subtle.ConstantTimeCompare([]byte(got), []byte(stored)) == 1 {
		return true
	}
	if envHash != "" && subtle.ConstantTimeCompare([]byte(got), []byte(envHash)) == 1 {
		return true
	}
	return false
}

func (s *Server) changePassword(current, next, confirm string) error {
	if !s.credentialsMatch(s.username, current) {
		return errors.New("当前密码不正确")
	}
	next = strings.TrimSpace(next)
	if next != confirm {
		return errors.New("两次输入的新密码不一致")
	}
	n := utf8.RuneCountInString(next)
	if n < 8 || n > 72 {
		return errors.New("新密码长度需要在 8 到 72 个字符之间")
	}
	if next == current {
		return errors.New("新密码需要和当前密码不同")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(next), bcrypt.DefaultCost)
	if err != nil {
		return errors.New("密码保存失败")
	}
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	s.passHash = string(hash)
	return s.saveAccessLocked()
}

func (s *Server) changeAllowlist(entries []string, clientIP string) error {
	nets, normalized, err := parseAllowed(entries)
	if err != nil {
		return err
	}
	if len(nets) == 0 {
		return errors.New("至少保留一条允许访问的地址")
	}
	if len(normalized) > 64 {
		return errors.New("允许访问的地址最多 64 条")
	}
	ip := net.ParseIP(clientIP)
	if ip == nil {
		return errors.New("无法确认当前访问地址")
	}
	ok := false
	for _, n := range nets {
		if n.Contains(ip) {
			ok = true
			break
		}
	}
	if !ok {
		return errors.New("新名单必须包含你当前的访问地址 " + clientIP)
	}
	s.accessMu.Lock()
	defer s.accessMu.Unlock()
	s.allowedNets = nets
	s.allowedIPs = normalized
	return s.saveAccessLocked()
}
