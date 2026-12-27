package plugins

import (
	"os"
	"testing"

	"github.com/edgeview/edgeview/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeLLMService(provider, model, secretKey string) parser.EdgeviewServiceConfiguration {
	return parser.EdgeviewServiceConfiguration{
		Commands: []parser.Command{
			{RegexStr: "^(.+)$", Plugin: LLMServicePluginName},
		},
		Plugin: parser.Plugin{
			LLMProvider:     provider,
			LLMModel:        model,
			OpenAISecretKey: secretKey,
		},
	}
}

func TestLLMPluginValidator_Name(t *testing.T) {
	validator := &LLMPluginValidator{}
	assert.Equal(t, LLMServicePluginName, validator.Name())
}

func TestLLMPluginValidator_NotUsed(t *testing.T) {
	validator := &LLMPluginValidator{}

	config := parser.EdgeviewServiceConfiguration{
		Commands: []parser.Command{
			{RegexStr: "^(.+)$", Plugin: "SomeOtherPlugin"},
		},
	}

	issues := validator.Validate(config)
	assert.Empty(t, issues)
}

func TestLLMPluginValidator_EmptyProvider(t *testing.T) {
	validator := &LLMPluginValidator{}

	config := makeLLMService("", "llama3", "")

	issues := validator.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelError, issues[0].Level)
	assert.Contains(t, issues[0].Message, "requires llmProvider")
}

func TestLLMPluginValidator_InvalidProvider(t *testing.T) {
	validator := &LLMPluginValidator{}

	config := makeLLMService("invalid", "llama3", "")

	issues := validator.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelError, issues[0].Level)
	assert.Contains(t, issues[0].Message, "invalid llmProvider")
}

func TestLLMPluginValidator_ValidOllamaProvider(t *testing.T) {
	validator := &LLMPluginValidator{}

	config := makeLLMService("ollama", "llama3", "")

	issues := validator.Validate(config)
	assert.Empty(t, issues)
}

func TestLLMPluginValidator_ValidOpenAIProvider(t *testing.T) {
	validator := &LLMPluginValidator{}

	config := makeLLMService("openai", "gpt-4o", "sk-test-key")

	issues := validator.Validate(config)
	assert.Empty(t, issues)
}

func TestLLMPluginValidator_EmptyModel(t *testing.T) {
	validator := &LLMPluginValidator{}

	config := makeLLMService("ollama", "", "")

	issues := validator.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelError, issues[0].Level)
	assert.Contains(t, issues[0].Message, "requires llmModel")
}

func TestLLMPluginValidator_OpenAIEmptySecretKey(t *testing.T) {
	t.Setenv(LLMAPIKeyEnv, "")
	validator := &LLMPluginValidator{}

	config := makeLLMService("openai", "gpt-4o", "")

	issues := validator.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelWarning, issues[0].Level)
	assert.Contains(t, issues[0].Message, "openAISecretKey is empty")
}

func TestLLMPluginValidator_OpenAISecretKeyFromEnv(t *testing.T) {
	t.Setenv(LLMAPIKeyEnv, "test-only-key")
	issues := (&LLMPluginValidator{}).Validate(makeLLMService("openai", "gpt-4o", ""))
	assert.Empty(t, issues)
	assert.Equal(t, "test-only-key", os.Getenv(LLMAPIKeyEnv))
}

func TestLLMPluginValidator_OllamaEmptySecretKey(t *testing.T) {
	validator := &LLMPluginValidator{}

	config := makeLLMService("ollama", "llama3", "")

	issues := validator.Validate(config)
	assert.Empty(t, issues)
}

func TestLLMPluginValidator_FallbackCommand(t *testing.T) {
	validator := &LLMPluginValidator{}

	config := parser.EdgeviewServiceConfiguration{
		FallbackCommand: parser.Command{
			Plugin: LLMServicePluginName,
		},
		Plugin: parser.Plugin{
			LLMProvider: "",
			LLMModel:    "",
		},
	}

	issues := validator.Validate(config)
	assert.Len(t, issues, 2)
	assert.Equal(t, parser.LevelError, issues[0].Level)
	assert.Contains(t, issues[0].Message, "requires llmProvider")
	assert.Equal(t, parser.LevelError, issues[1].Level)
	assert.Contains(t, issues[1].Message, "requires llmModel")
}

// A key left in the old variable (typically the project .env) must not be used.
func TestLLMAPIKey_LegacyVariableIsIgnored(t *testing.T) {
	t.Setenv(LLMAPIKeyEnv, "")
	t.Setenv("OPEN_AI_SECRET_KEY", "sk-from-project-env")
	assert.Equal(t, "", LLMAPIKeyFromEnv())

	svc := InitLLMService(LLMService{Provider: OpenAI})
	assert.Equal(t, "", svc.OpenAIKey)

	issues := (&LLMPluginValidator{}).Validate(makeLLMService("openai", "gpt-4o", ""))
	require.Len(t, issues, 1)
	assert.Contains(t, issues[0].Message, "EDGEVIEW_LLM_API_KEY")

	t.Setenv(LLMAPIKeyEnv, "sk-from-env-llm")
	assert.Equal(t, "sk-from-env-llm", LLMAPIKeyFromEnv())
}
