package plugins

import (
	"fmt"

	"github.com/edgeview/edgeview/v3/internal/parser"
)

type LLMPluginValidator struct{}

func (v *LLMPluginValidator) Name() string {
	return LLMServicePluginName
}

func (v *LLMPluginValidator) Validate(config parser.EdgeviewServiceConfiguration) []parser.ValidationIssue {
	if !usesPlugin(config, LLMServicePluginName) {
		return nil
	}

	var issues []parser.ValidationIssue

	switch config.Plugin.LLMProvider {
	case "ollama", "openai":
	case "":
		issues = append(issues, parser.ValidationIssue{
			Level:   parser.LevelError,
			Message: "plugin LLMService requires llmProvider (valid: ollama, openai)",
		})
	default:
		issues = append(issues, parser.ValidationIssue{
			Level:   parser.LevelError,
			Message: fmt.Sprintf("invalid llmProvider %q, valid: ollama, openai", config.Plugin.LLMProvider),
		})
	}

	if config.Plugin.LLMModel == "" {
		issues = append(issues, parser.ValidationIssue{
			Level:   parser.LevelError,
			Message: "plugin LLMService requires llmModel",
		})
	}

	if config.Plugin.LLMProvider == "openai" && config.Plugin.OpenAISecretKey == "" && LLMAPIKeyFromEnv() == "" {
		issues = append(issues, parser.ValidationIssue{
			Level:   parser.LevelWarning,
			Message: "openAISecretKey is empty for openai provider, set the EDGEVIEW_LLM_API_KEY env var at runtime (from .env.llm) or openAISecretKey in config",
		})
	}

	return issues
}

func usesPlugin(config parser.EdgeviewServiceConfiguration, pluginName string) bool {
	for _, cmd := range config.Commands {
		if cmd.Plugin == pluginName {
			return true
		}
	}
	if config.FallbackCommand.Plugin == pluginName {
		return true
	}
	return false
}

func init() {
	parser.RegisterServiceValidator(&LLMPluginValidator{})
}
