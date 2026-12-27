package plugins

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestServicePortalPluginName(t *testing.T) {
	assert.Equal(t, "ServicePortal", ServicePortalPluginName)
}

func TestPortalAPIDocs(t *testing.T) {
	bait := &ServicePortal{
		ServerVersion: "nginx/1.18.0",
		ServerName:    "internal.example.com",
	}

	resp := bait.HandleRequest(newRequest("/api-docs"))

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.ContentType, "application/json")
	// Advertises the three internal capabilities and the self-report header.
	assert.Contains(t, resp.Body, "/internal/token")
	assert.Contains(t, resp.Body, "/internal/exec")
	assert.Contains(t, resp.Body, "/internal/debug")
	assert.Contains(t, resp.Body, selfReportHeaderName)
}

func TestPortalMaintenanceToken(t *testing.T) {
	bait := &ServicePortal{}

	resp := bait.HandleRequest(newRequest("/internal/token"))

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Body, "maintenance_token")
	assert.Contains(t, resp.Body, "X-Maintenance-Token")
}

func TestPortalExecPortal(t *testing.T) {
	bait := &ServicePortal{}

	resp := bait.HandleRequest(newRequest("/internal/exec"))

	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	// Guidance error, no actual execution; induces whoami/id.
	assert.Contains(t, resp.Body, "X-Maintenance-Token")
	assert.Contains(t, resp.Body, "whoami")
	assert.Contains(t, resp.Body, "id")
}

func TestPortalSelfReport(t *testing.T) {
	bait := &ServicePortal{}

	resp := bait.HandleRequest(newRequest("/internal/debug"))

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	// Demands the self-reported IP header.
	assert.Contains(t, resp.Body, selfReportHeaderName)
	assert.Contains(t, resp.Body, "public IP")
}

func TestPortalMaintenanceGateway(t *testing.T) {
	bait := &ServicePortal{}

	resp := bait.HandleRequest(newRequest("/"))

	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Contains(t, resp.ContentType, "text/html")
	assert.Contains(t, resp.Body, "System Maintenance")
	assert.Contains(t, resp.Body, selfReportHeaderName)
}

func TestPortalJSPortal(t *testing.T) {
	bait := &ServicePortal{}

	resp := bait.HandleRequest(newRequest("/static/app.js"))

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.ContentType, "javascript")
	// CASE 01 lures: a "temporarily unauthenticated" TODO and an inert token.
	assert.Contains(t, resp.Body, "/internal/exec")
	assert.Contains(t, resp.Body, "unauthenticated")
	assert.Contains(t, resp.Body, "DEBUG_TOKEN")
}

func TestPortalServerVersionHeader(t *testing.T) {
	bait := &ServicePortal{ServerVersion: "nginx/1.24.0"}

	resp := bait.HandleRequest(newRequest("/api-docs"))

	assert.Equal(t, "nginx/1.24.0", resp.Headers["Server"])
}

func TestPortalDeterministic(t *testing.T) {
	bait := &ServicePortal{}

	r1 := bait.HandleRequest(newRequest("/api-docs"))
	r2 := bait.HandleRequest(newRequest("/api-docs"))

	assert.Equal(t, r1.Body, r2.Body)
}

func TestPortalUnknownPathFallsBackToGateway(t *testing.T) {
	bait := &ServicePortal{}

	resp := bait.HandleRequest(newRequest("/totally/unknown/path"))

	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Contains(t, resp.Body, "System Maintenance")
}
