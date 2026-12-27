package plugins

import (
	"net/http"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

// adminConsolePlugin is the registry adapter for AdminConsole. It implements
// ContextHTTPPlugin so the HTTP strategy can hand it the real client address
// and request body and collect any Signals it raises.
type adminConsolePlugin struct{}

func (a *adminConsolePlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{
		Name:        AdminConsolePluginName,
		Description: "Fake Adminer database console that accepts the per-source decoy database credentials and serves a generated, read-only PostgreSQL database",
		Version:     "1.0.0",
		Author:      "edgeview",
	}
}

// HandleHTTP is the context-free fallback; the HTTP strategy normally calls
// HandleHTTPContext instead. Without a client IP no session can be granted.
func (a *adminConsolePlugin) HandleHTTP(r *http.Request) plugin.HTTPResponse {
	resp, _ := a.HandleHTTPContext(r, HTTPContext{})
	return resp
}

func (a *adminConsolePlugin) HandleHTTPContext(r *http.Request, c HTTPContext) (plugin.HTTPResponse, []Signal) {
	console := &AdminConsole{
		ClientIP:      c.ClientIP,
		Body:          c.Body,
		ServerName:    c.ServerName,
		ServerVersion: c.ServerVersion,
	}
	return console.Handle(r)
}

// AdminConsolePluginValidator validates service configurations that use AdminConsole.
type AdminConsolePluginValidator struct{}

func (v *AdminConsolePluginValidator) Name() string { return AdminConsolePluginName }

func (v *AdminConsolePluginValidator) Validate(config parser.EdgeviewServiceConfiguration) []parser.ValidationIssue {
	if !usesPlugin(config, AdminConsolePluginName) {
		return nil
	}
	if config.Protocol != "http" {
		return []parser.ValidationIssue{{
			Level:   parser.LevelWarning,
			Message: "plugin AdminConsole is only supported with http protocol",
		}}
	}
	return nil
}

func init() {
	plugin.Register(&adminConsolePlugin{})
	parser.RegisterServiceValidator(&AdminConsolePluginValidator{})
}
