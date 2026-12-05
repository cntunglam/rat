package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/stretchr/testify/require"
)

func TestNewProvider_AnthropicNeedsKeyEnv(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "")
	_, err := newProvider(config.ProviderConfig{Name: "anthropic"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "ANTHROPIC_API_KEY")

	t.Setenv("MY_KEY", "")
	_, err = newProvider(config.ProviderConfig{APIKeyEnv: "MY_KEY"})
	require.ErrorContains(t, err, "MY_KEY")

	t.Setenv("ANTHROPIC_API_KEY", "sk-secret")
	p, err := newProvider(config.ProviderConfig{})
	require.NoError(t, err)
	require.NotNil(t, p)
}

func TestNewProvider_OpenAICompatibleRequiresBaseURL(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "ambient")
	_, err := newProvider(config.ProviderConfig{Name: "openai-compatible", Model: "m"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "base_url")
}

func TestNewProvider_OpenAICompatibleDoesNotUseAmbientCloudKey(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "ambient")
	t.Setenv("MY_LOCAL_KEY", "configured")
	cfg := config.ProviderConfig{Name: "openai-compatible", BaseURL: "http://localhost:11434/v1", Model: "m", APIKeyEnv: "MY_LOCAL_KEY"}
	require.Equal(t, "configured", providerAPIKey(cfg))
	cfg.APIKeyEnv = ""
	require.Equal(t, "", providerAPIKey(cfg))
	p, err := newProvider(cfg)
	require.NoError(t, err)
	require.NotNil(t, p)

	// explicit cloud openai does use the default env var
	require.Equal(t, "ambient", providerAPIKey(config.ProviderConfig{Name: "openai"}))
}

func TestNewProvider_UnknownNameErrors(t *testing.T) {
	_, err := newProvider(config.ProviderConfig{Name: "bogus"})
	require.ErrorContains(t, err, "bogus")
}

// TestNewProvider_AnthropicHonorsBaseURLAndMaxTokens proves M6 and I2 at the
// factory (where the dead wiring lived): a configured base_url routes requests
// to the given endpoint (here a local mock, not the real API) and a configured
// max_tokens reaches the request body.
func TestNewProvider_AnthropicHonorsBaseURLAndMaxTokens(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"m","type":"message","role":"assistant","model":"m",` +
			`"content":[{"type":"text","text":"hi"}],"stop_reason":"end_turn","stop_sequence":null,` +
			`"usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer srv.Close()

	t.Setenv("ANTHROPIC_API_KEY", "sk-test")
	p, err := newProvider(config.ProviderConfig{Name: "anthropic", BaseURL: srv.URL, MaxTokens: 1234})
	require.NoError(t, err)
	_, err = p.Chat(context.Background(), []llm.Message{{Role: "user", Text: "hi"}}, nil)
	require.NoError(t, err, "request must reach the configured base_url, proving M6")
	require.Contains(t, body, `"max_tokens":1234`, "configured max_tokens must reach the request body (I2)")
}
