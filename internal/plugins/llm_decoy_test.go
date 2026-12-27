package plugins

import (
	"testing"

	"github.com/edgeview/edgeview/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
)

func TestDecoyDirective_Disabled(t *testing.T) {
	hp := &LLMService{Protocol: tracer.HTTP}
	d, ok := hp.decoyDirective()
	assert.False(t, ok)
	assert.Equal(t, "", d)
}

func TestDecoyDirective_Custom(t *testing.T) {
	hp := &LLMService{Protocol: tracer.HTTP, DecoyEnabled: true, DecoyPrompt: "plant fake JWT tokens"}
	d, ok := hp.decoyDirective()
	assert.True(t, ok)
	assert.Equal(t, "plant fake JWT tokens", d)
}

func TestDecoyDirective_DefaultSSH(t *testing.T) {
	hp := &LLMService{Protocol: tracer.SSH, DecoyEnabled: true}
	d, ok := hp.decoyDirective()
	assert.True(t, ok)
	assert.Equal(t, defaultDecoyPromptSSH, d)
}

func TestDecoyDirective_DefaultHTTP(t *testing.T) {
	hp := &LLMService{Protocol: tracer.HTTP, DecoyEnabled: true}
	d, ok := hp.decoyDirective()
	assert.True(t, ok)
	assert.Equal(t, defaultDecoyPromptHTTP, d)
}

func TestDecoyDirective_TCPRequiresCustom(t *testing.T) {
	hp := &LLMService{Protocol: tracer.TCP, DecoyEnabled: true}
	d, ok := hp.decoyDirective()
	assert.False(t, ok)
	assert.Equal(t, "", d)
}

func TestBuildPrompt_InjectsDecoyDirective(t *testing.T) {
	hp := &LLMService{Protocol: tracer.SSH, DecoyEnabled: true}
	messages, err := hp.buildPrompt("ls -la")
	assert.NoError(t, err)

	assert.Equal(t, SYSTEM.String(), messages[0].Role)
	assert.Equal(t, SYSTEM.String(), messages[1].Role)
	assert.Equal(t, defaultDecoyPromptSSH, messages[1].Content)

	// The user command is always the final message.
	last := messages[len(messages)-1]
	assert.Equal(t, USER.String(), last.Role)
	assert.Equal(t, "ls -la", last.Content)
}

func TestBuildPrompt_NoDecoyWhenDisabled(t *testing.T) {
	hp := &LLMService{Protocol: tracer.SSH}
	messages, err := hp.buildPrompt("ls -la")
	assert.NoError(t, err)

	for _, m := range messages {
		assert.NotEqual(t, defaultDecoyPromptSSH, m.Content, "decoy directive must be absent when disabled")
	}
}

func TestBuildPrompt_HTTPIncludesHistory(t *testing.T) {
	hp := &LLMService{
		Protocol: tracer.HTTP,
		Histories: []Message{
			{Role: USER.String(), Content: "GET /admin"},
			{Role: ASSISTANT.String(), Content: "<h1>403 Forbidden</h1>"},
		},
	}
	messages, err := hp.buildPrompt("GET /admin/.env")
	assert.NoError(t, err)

	found := false
	for _, m := range messages {
		if m.Role == USER.String() && m.Content == "GET /admin" {
			found = true
		}
	}
	assert.True(t, found, "HTTP prompt must include prior conversation history")
}
