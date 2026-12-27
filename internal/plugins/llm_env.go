package plugins

import (
	"os"
	"sync"

	log "github.com/sirupsen/logrus"
)

// LLMAPIKeyEnv is the only environment variable the LLM integration reads its
// API key from. By convention it lives in a dedicated env file (.env.llm),
// separate from the project's .env (dashboard credentials, cloud token, ...), so
// the two sets of secrets are never mixed, rotated or shared together.
const LLMAPIKeyEnv = "EDGEVIEW_LLM_API_KEY"

// legacyLLMAPIKeyEnv was the previous variable name, normally set in .env. It is
// deliberately no longer honoured, so a key left behind in the project .env is
// not picked up silently.
const legacyLLMAPIKeyEnv = "OPEN_AI_SECRET_KEY"

var legacyKeyWarnOnce sync.Once

// LLMAPIKeyFromEnv returns the LLM API key from EDGEVIEW_LLM_API_KEY. A set
// OPEN_AI_SECRET_KEY is ignored with a one-time warning explaining the move.
// Ollama needs no key; this is only relevant to the openai provider.
func LLMAPIKeyFromEnv() string {
	if os.Getenv(legacyLLMAPIKeyEnv) != "" {
		legacyKeyWarnOnce.Do(func() {
			log.Warnf("%s is set but ignored: move the LLM key to %s in a separate env file (.env.llm), not the project .env", legacyLLMAPIKeyEnv, LLMAPIKeyEnv)
		})
	}
	return os.Getenv(LLMAPIKeyEnv)
}
