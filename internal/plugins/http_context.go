package plugins

import (
	"net/http"

	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

// HTTPContext is the per-request information the HTTP strategy already knows
// but a plain plugin.HTTPPlugin cannot see: the real client address (after the
// trusted-proxy logic), the request body (already consumed from the request),
// and the service's configured banner.
type HTTPContext struct {
	ClientIP      string
	Body          string
	ServerName    string
	ServerVersion string
}

// Signal is a notable thing a plugin observed while serving a request (e.g. a
// decoy credential being used). The HTTP strategy turns each one into its own
// high-priority trace event so it stands out in the dashboard instead of being
// buried in the raw request log.
type Signal struct {
	Msg    string            // event message, e.g. "Decoy credential used"
	Reason string            // short human-readable alert reason
	Meta   map[string]string // extra fields stored in the event Metadata
}

// ContextHTTPPlugin is an HTTPPlugin that wants HTTPContext and may emit
// Signals. The HTTP strategy prefers HandleHTTPContext when a plugin has it.
type ContextHTTPPlugin interface {
	plugin.HTTPPlugin
	HandleHTTPContext(r *http.Request, c HTTPContext) (plugin.HTTPResponse, []Signal)
}
