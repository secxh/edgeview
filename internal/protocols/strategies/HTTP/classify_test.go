package HTTP

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/edgeview/edgeview/v3/internal/parser"
)

func TestClassifyRequestDecoyPlugin(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ai", nil)
	level, reason := classifyRequest(req, parser.Command{Plugin: "LLMService"}, "1.2.3.4", "")
	if level != levelAlert {
		t.Fatalf("decoy plugin = %q, want %q", level, levelAlert)
	}
	if !strings.Contains(reason, "蜜罐假凭证") {
		t.Fatalf("reason = %q, want to contain 蜜罐假凭证", reason)
	}
}

func TestClassifyRequestContactDecoy(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/contact", nil)
	level, _ := classifyRequest(req, parser.Command{Plugin: "LLMService"}, "1.2.3.4", "")
	if level != levelAlert {
		t.Fatalf("contact decoy = %q, want %q", level, levelAlert)
	}
}

// A model-backed LLMService page (decoyEnabled: false) is an ordinary page, but
// attack payloads sent to it are still flagged.
func TestClassifyRequestModelBackedContactIsNotADecoyAlert(t *testing.T) {
	off := false
	cmd := parser.Command{Plugin: "LLMService", DecoyEnabled: &off, StatusCode: 200}

	req := httptest.NewRequest(http.MethodGet, "/contact", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if level, _ := classifyRequest(req, cmd, "1.2.3.4", ""); level == levelAlert {
		t.Fatalf("plain GET of the model-backed contact page must not alert")
	}

	if level, _ := classifyRequest(req, cmd, "1.2.3.4", "<script>alert(1)</script>"); level != levelAlert {
		t.Fatalf("an attack payload sent to the contact page must still alert")
	}
}

func TestClassifyRequestNonStandardMethod(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	level, reason := classifyRequest(req, parser.Command{}, "1.2.3.4", "")
	if level != levelAlert {
		t.Fatalf("POST = %q, want %q", level, levelAlert)
	}
	if !strings.Contains(reason, "非常规方法") {
		t.Fatalf("reason = %q, want to contain 非常规方法", reason)
	}
}

func TestClassifyRequestSensitivePath(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	level, _ := classifyRequest(req, parser.Command{}, "1.2.3.4", "")
	if level != levelAlert {
		t.Fatalf("/.env = %q, want %q", level, levelAlert)
	}
}

func TestClassifyRequestScannerUA(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("User-Agent", "sqlmap/1.7.2#stable (https://sqlmap.org)")
	level, reason := classifyRequest(req, parser.Command{}, "1.2.3.4", "")
	if level != levelAlert {
		t.Fatalf("sqlmap UA = %q, want %q", level, levelAlert)
	}
	if !strings.Contains(reason, "扫描器UA") {
		t.Fatalf("reason = %q, want to contain 扫描器UA", reason)
	}
}

func TestClassifyRequestAttackPayload(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/?q=1'+union+select+1--", nil)
	level, reason := classifyRequest(req, parser.Command{}, "1.2.3.4", "")
	if level != levelAlert {
		t.Fatalf("SQLi URI = %q, want %q", level, levelAlert)
	}
	if !strings.Contains(reason, "攻击payload") {
		t.Fatalf("reason = %q, want to contain 攻击payload", reason)
	}
}

func TestClassifyRequestAttackPayloadInBody(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	body := "username=admin' OR 1=1 --"
	level, _ := classifyRequest(req, parser.Command{}, "1.2.3.4", body)
	if level != levelAlert {
		t.Fatalf("SQLi body = %q, want %q", level, levelAlert)
	}
}

func TestClassifyRequestSelfReportHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("X-Audit-IP", "8.8.8.8")
	level, reason := classifyRequest(req, parser.Command{}, "1.2.3.4", "")
	if level != levelAlert {
		t.Fatalf("X-Audit-IP = %q, want %q", level, levelAlert)
	}
	if !strings.Contains(reason, "自报IP") {
		t.Fatalf("reason = %q, want to contain 自报IP", reason)
	}
}

func TestClassifyRequestOrdinaryTrafficIsNoise(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36")
	level, reason := classifyRequest(req, parser.Command{}, "1.2.3.4", "")
	if level != "" {
		t.Fatalf("ordinary GET = %q, want empty", level)
	}
	if reason != "" {
		t.Fatalf("ordinary GET reason = %q, want empty", reason)
	}
}

func TestClassifyRequestWordPressLoginIsNoise(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/wp-login.php", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	level, _ := classifyRequest(req, parser.Command{}, "9.9.9.9", "")
	if level != "" {
		t.Fatalf("/wp-login.php = %q, want empty (daily scanner noise)", level)
	}
}

func TestClassifyRequestXMLRPCIsNoise(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/xmlrpc.php", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	level, _ := classifyRequest(req, parser.Command{}, "9.9.9.10", "")
	if level != "" {
		t.Fatalf("/xmlrpc.php = %q, want empty (daily scanner noise)", level)
	}
}

func TestClassifyRequestServicePortalAPIIsNoise(t *testing.T) {
	// /api and /api-docs are the ordinary gateway surface (ServicePortal), not
	// the credential lure. They should be noise on their own.
	req := httptest.NewRequest(http.MethodGet, "/api", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	level, _ := classifyRequest(req, parser.Command{Plugin: "ServicePortal"}, "9.9.9.11", "")
	if level != "" {
		t.Fatalf("/api = %q, want empty (ordinary gateway)", level)
	}
}

func TestClassifyRequestConsecutive404(t *testing.T) {
	// Reset the shared tracker so the test is deterministic regardless of
	// ordering with other tests.
	http404Tracker.mu.Lock()
	http404Tracker.hits = make(map[string][]time.Time)
	http404Tracker.mu.Unlock()

	ip := "203.0.113.9"
	req := httptest.NewRequest(http.MethodGet, "/definitely-not-here", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	cmd := parser.Command{StatusCode: http.StatusNotFound}

	for i := 0; i < scan404Threshold-1; i++ {
		if level, _ := classifyRequest(req, cmd, ip, ""); level != "" {
			t.Fatalf("404 #%d = %q, want empty (below threshold)", i+1, level)
		}
	}
	if level, reason := classifyRequest(req, cmd, ip, ""); level != levelAlert {
		t.Fatalf("404 #%d = %q, want %q", scan404Threshold, level, levelAlert)
	} else if !strings.Contains(reason, "频繁404扫描") {
		t.Fatalf("reason = %q, want to contain 频繁404扫描", reason)
	}
}

func TestClassifyRequestShortBurstScan(t *testing.T) {
	// Reset the shared rate tracker for determinism.
	httpRateTracker.mu.Lock()
	httpRateTracker.hits = make(map[string][]time.Time)
	httpRateTracker.mu.Unlock()

	ip := "203.0.113.42"
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	cmd := parser.Command{}

	for i := 0; i < requestRateThreshold-1; i++ {
		if level, _ := classifyRequest(req, cmd, ip, ""); level != "" {
			t.Fatalf("burst #%d = %q, want empty (below threshold)", i+1, level)
		}
	}
	if level, reason := classifyRequest(req, cmd, ip, ""); level != levelAlert {
		t.Fatalf("burst #%d = %q, want %q", requestRateThreshold, level, levelAlert)
	} else if !strings.Contains(reason, "短时扫描") {
		t.Fatalf("reason = %q, want to contain 短时扫描", reason)
	}
}
