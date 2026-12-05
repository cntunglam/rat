package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/llm"
)

const (
	defaultAnthropicKeyEnv = "ANTHROPIC_API_KEY"
	defaultOpenAIKeyEnv    = "OPENAI_API_KEY"
	defaultAnthropicModel  = "claude-opus-5-5"
)

// keyEnvName returns the environment variable the API key is read from: the
// explicit cfg.APIKeyEnv when set, else the provider default. It returns "" for
// providers with no ambient default (notably openai-compatible), which keeps
// that path fail-closed: its key must come solely from cfg.APIKeyEnv.
func keyEnvName(cfg config.ProviderConfig) string {
	if cfg.APIKeyEnv != "" {
		return cfg.APIKeyEnv
	}
	switch cfg.Name {
	case "", config.ProviderAnthropic:
		return defaultAnthropicKeyEnv
	case config.ProviderOpenAI:
		return defaultOpenAIKeyEnv
	default:
		return ""
	}
}

// providerAPIKey resolves the API key from the environment. Only the
// openai-compatible (local) provider is fail-closed: its key comes solely from
// cfg.APIKeyEnv and never from an ambient cloud default.
func providerAPIKey(cfg config.ProviderConfig) string {
	envName := keyEnvName(cfg)
	if envName == "" {
		return ""
	}
	return os.Getenv(envName)
}

// newProvider is the factory for the real LLM provider. Keys are read from
// the environment only, and errors name the variable, never a value.
func newProvider(cfg config.ProviderConfig) (llm.Provider, error) {
	switch cfg.Name {
	case "", config.ProviderAnthropic:
		key := providerAPIKey(cfg)
		if key == "" {
			return nil, fmt.Errorf("anthropic provider: environment variable %s is not set", keyEnvName(cfg))
		}
		model := cfg.Model
		if model == "" {
			model = defaultAnthropicModel
		}
		// Honor a configured base_url so an operator can point Anthropic at a
		// proxy; empty falls back to the SDK default.
		return llm.NewAnthropic(key, model, cfg.BaseURL, cfg.MaxTokens), nil
	case config.ProviderOpenAI:
		key := providerAPIKey(cfg)
		if key == "" {
			return nil, fmt.Errorf("openai provider: environment variable %s is not set", keyEnvName(cfg))
		}
		return llm.NewOpenAI(key, cfg.Model, cfg.BaseURL, cfg.MaxTokens), nil
	case config.ProviderOpenAICompatible:
		if cfg.BaseURL == "" {
			return nil, errors.New("openai-compatible provider requires base_url (local endpoint); refusing to fall back to a cloud default")
		}
		return llm.NewOpenAICompatible(providerAPIKey(cfg), cfg.Model, cfg.BaseURL, cfg.MaxTokens), nil
	default:
		return nil, fmt.Errorf("unknown provider %q (want %q, %q or %q)", cfg.Name,
			config.ProviderAnthropic, config.ProviderOpenAI, config.ProviderOpenAICompatible)
	}
}
