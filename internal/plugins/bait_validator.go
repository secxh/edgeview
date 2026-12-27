package plugins

import (
	"github.com/edgeview/edgeview/v3/internal/parser"
)

// ServicePortalPluginValidator validates service configurations that use ServicePortal.
type ServicePortalPluginValidator struct{}

func (v *ServicePortalPluginValidator) Name() string {
	return ServicePortalPluginName
}

func (v *ServicePortalPluginValidator) Validate(config parser.EdgeviewServiceConfiguration) []parser.ValidationIssue {
	if !usesPlugin(config, ServicePortalPluginName) {
		return nil
	}

	var issues []parser.ValidationIssue

	if config.Protocol != "http" {
		issues = append(issues, parser.ValidationIssue{
			Level:   parser.LevelWarning,
			Message: "plugin ServicePortal is only supported with http protocol",
		})
	}

	return issues
}

func init() {
	parser.RegisterServiceValidator(&ServicePortalPluginValidator{})
}
