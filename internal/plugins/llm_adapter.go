package plugins

import (
	"context"
	"fmt"

	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/edgeview/edgeview/v3/pkg/plugin"
)

// llmServicePlugin is the registry adapter for LLMService.
// It bridges the pkg/plugin.CommandPlugin interface to the internal LLMService implementation.
type llmServicePlugin struct{}

func (l *llmServicePlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{
		Name:        LLMServicePluginName,
		Description: "LLM-powered response generator — emulates realistic system behaviour via OpenAI or Ollama",
		Version:     "1.0.0",
		Author:      "edgeview",
	}
}

func (l *llmServicePlugin) Execute(ctx context.Context, req plugin.CommandRequest) (string, error) {
	proto, ok := tracer.ProtocolFromString(req.Protocol)
	if !ok {
		return "", fmt.Errorf("llm plugin: unknown protocol %q", req.Protocol)
	}

	// HTTP decoys are served from a deterministic, format-correct fake
	// credential set derived from the client IP. No LLM round-trip keeps the
	// lure fast and its format stable regardless of model quality.
	if proto == tracer.HTTP && req.Config.DecoyEnabled {
		tracer.ModelTraceFrom(ctx).Mark(tracer.ModelDecoy)
		return generateDeterministicHTTPDecoy(req.ClientIP, len(req.History)), nil
	}

	llmProvider, err := FromStringToLLMProvider(req.Config.LLMProvider)
	if err != nil {
		return "", fmt.Errorf("llm plugin: %w", err)
	}

	hp := &LLMService{
		Histories:               MessagesFromPlugin(req.History),
		OpenAIKey:               req.Config.OpenAISecretKey,
		Protocol:                proto,
		Host:                    req.Config.Host,
		Model:                   req.Config.LLMModel,
		Provider:                llmProvider,
		CustomPrompt:            req.Config.Prompt,
		InputValidationEnabled:  req.Config.InputValidationEnabled,
		InputValidationPrompt:   req.Config.InputValidationPrompt,
		OutputValidationEnabled: req.Config.OutputValidationEnabled,
		OutputValidationPrompt:  req.Config.OutputValidationPrompt,
		RateLimitEnabled:        req.Config.RateLimitEnabled,
		RateLimitRequests:       req.Config.RateLimitRequests,
		RateLimitWindowSeconds:  req.Config.RateLimitWindowSeconds,
		DecoyEnabled:            req.Config.DecoyEnabled,
		DecoyPrompt:             req.Config.DecoyPrompt,
	}
	svc := InitLLMService(*hp)
	svc.Trace = tracer.ModelTraceFrom(ctx)

	out, err := svc.ExecuteModel(req.Command, req.ClientIP)
	if err != nil && svc.Trace != nil && svc.Trace.Facts().Outcome == "" {
		svc.Trace.Mark(tracer.ModelError)
	}
	return out, err
}

func init() {
	plugin.Register(&llmServicePlugin{})
}
