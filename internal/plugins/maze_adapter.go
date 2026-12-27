package plugins

import (
	"net/http"

	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

// siteIndexPlugin is the registry adapter for SiteIndex.
// It implements plugin.HTTPPlugin so the HTTP strategy can dispatch to it
// via the registry instead of hardcoded string checks.
type siteIndexPlugin struct{}

func (m *siteIndexPlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{
		Name:        SiteIndexPluginName,
		Description: "Infinite deterministic directory maze — generates realistic Apache-style directory listings",
		Version:     "1.0.0",
		Author:      "edgeview",
	}
}

func (m *siteIndexPlugin) HandleHTTP(r *http.Request) plugin.HTTPResponse {
	maze := &SiteIndex{}

	// Config values (ServerVersion, ServerName) are injected at dispatch time
	// by the HTTP strategy using the service configuration, so they are not
	// available here. The HTTP strategy sets them on a fresh SiteIndex
	// directly when it needs configuration-aware behaviour.
	resp := maze.HandleRequest(r)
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
	plugin.Register(&siteIndexPlugin{})
}
