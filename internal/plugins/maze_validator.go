package plugins

import (
	"github.com/edgeview/edgeview/v3/internal/parser"
)

type SiteIndexPluginValidator struct{}

func (v *SiteIndexPluginValidator) Name() string {
	return SiteIndexPluginName
}

func (v *SiteIndexPluginValidator) Validate(config parser.EdgeviewServiceConfiguration) []parser.ValidationIssue {
	if !usesPlugin(config, SiteIndexPluginName) {
		return nil
	}

	var issues []parser.ValidationIssue

	if config.Protocol != "http" {
		issues = append(issues, parser.ValidationIssue{
			Level:   parser.LevelWarning,
			Message: "plugin SiteIndex is only supported with http protocol",
		})
	}

	return issues
}

func init() {
	parser.RegisterServiceValidator(&SiteIndexPluginValidator{})
}
