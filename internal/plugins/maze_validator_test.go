package plugins

import (
	"testing"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/stretchr/testify/assert"
)

func makeSiteIndexService(protocol string) parser.EdgeviewServiceConfiguration {
	return parser.EdgeviewServiceConfiguration{
		Protocol: protocol,
		Commands: []parser.Command{
			{RegexStr: "^(.+)$", Plugin: SiteIndexPluginName},
		},
	}
}

func TestSiteIndexPluginValidator_Name(t *testing.T) {
	validator := &SiteIndexPluginValidator{}
	assert.Equal(t, SiteIndexPluginName, validator.Name())
}

func TestSiteIndexPluginValidator_NotUsed(t *testing.T) {
	validator := &SiteIndexPluginValidator{}

	config := parser.EdgeviewServiceConfiguration{
		Commands: []parser.Command{
			{RegexStr: "^(.+)$", Plugin: "SomeOtherPlugin"},
		},
	}

	issues := validator.Validate(config)
	assert.Empty(t, issues)
}

func TestSiteIndexPluginValidator_HTTPProtocol(t *testing.T) {
	validator := &SiteIndexPluginValidator{}

	config := makeSiteIndexService("http")

	issues := validator.Validate(config)
	assert.Empty(t, issues)
}

func TestSiteIndexPluginValidator_SSHProtocol(t *testing.T) {
	validator := &SiteIndexPluginValidator{}

	config := makeSiteIndexService("ssh")

	issues := validator.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelWarning, issues[0].Level)
	assert.Contains(t, issues[0].Message, "only supported with http protocol")
}

func TestSiteIndexPluginValidator_TelnetProtocol(t *testing.T) {
	validator := &SiteIndexPluginValidator{}

	config := makeSiteIndexService("telnet")

	issues := validator.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelWarning, issues[0].Level)
	assert.Contains(t, issues[0].Message, "only supported with http protocol")
}

func TestSiteIndexPluginValidator_EmptyProtocol(t *testing.T) {
	validator := &SiteIndexPluginValidator{}

	config := makeSiteIndexService("")

	issues := validator.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelWarning, issues[0].Level)
	assert.Contains(t, issues[0].Message, "only supported with http protocol")
}
