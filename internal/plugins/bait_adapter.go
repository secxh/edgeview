package plugins

import (
	"net/http"

	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

// servicePortalPlugin is the registry adapter for ServicePortal.
// It implements plugin.HTTPPlugin so the HTTP strategy can dispatch to it via
// the registry. ServerVersion/ServerName are injected at dispatch time by the
// HTTP strategy using the service configuration (mirroring SiteIndex).
type servicePortalPlugin struct{}

func (b *servicePortalPlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{
		Name:        ServicePortalPluginName,
		Description: "Indirect prompt-injection bait endpoints that induce AI agents to self-report their IP and keep probing",
		Version:     "1.0.0",
		Author:      "edgeview",
	}
}

func (b *servicePortalPlugin) HandleHTTP(r *http.Request) plugin.HTTPResponse {
	resp := (&ServicePortal{}).HandleRequest(r)
	headers := make(map[string]string, len(resp.Headers))
	for k, v := range resp.Headers {
		headers[k] = v
	}
	return plugin.HTTPResponse{
		StatusCode:  resp.StatusCode,
		Body:        resp.Body,
		Headers:     headers,
		ContentType: resp.ContentType,
	}
}

func init() {
	plugin.Register(&servicePortalPlugin{})
}
