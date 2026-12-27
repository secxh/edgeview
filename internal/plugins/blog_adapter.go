package plugins

import (
	"net/http"

	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

// blogArchivePlugin is the registry adapter for BlogArchive.
// It implements plugin.HTTPPlugin so the HTTP strategy can dispatch to it via the
// registry for every WordPress archive route (category / tag / author / single
// post / pagination / about).
type blogArchivePlugin struct{}

func (b *blogArchivePlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{
		Name:        BlogArchivePluginName,
		Description: "Deterministic WordPress archive renderer (categories, tags, authors, single posts, pagination) for the decoy blog",
		Version:     "1.0.0",
		Author:      "edgeview",
	}
}

func (b *blogArchivePlugin) HandleHTTP(r *http.Request) plugin.HTTPResponse {
	resp := (&BlogArchive{}).HandleRequest(r)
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
	plugin.Register(&blogArchivePlugin{})
}
