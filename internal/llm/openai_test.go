package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// capServer records the headers and body of the last request it received, so
// wire-level guarantees (auth/identity headers, request fields) can be asserted.
type capServer struct {
	hdr  http.Header
	body string
}

func newCapServer(t *testing.T, resp string) (*httptest.Server, *capServer) {
	t.Helper()
	cap := &capServer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		cap.hdr = r.Header.Clone()
		cap.body = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(resp))
	}))
	t.Cleanup(srv.Close)
	return srv, cap
}

func chatJSON(message, finish string) string {
	return `{"id":"c1","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,` +
		`"message":` + message + `,"finish_reason":"` + finish + `"}],` +
		`"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}`
}

const oaToolMsg = `{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function",` +
	`"function":{"name":"scan","arguments":"{\"host\":\"x\"}"}}]}`

func TestOpenAI_ParsesTextTurn(t *testing.T) {
	srv := mockServer(t, nil, 200, chatJSON(`{"role":"assistant","content":"hello"}`, "stop"))
	r, err := NewOpenAI("test-key", "some-model", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, "hello", r.Text)
	assert.Equal(t, StopEndTurn, r.StopReason)
	assert.Equal(t, Usage{InputTokens: 11, OutputTokens: 7}, r.Usage)
	assert.NotNil(t, r.Native)
}

func TestOpenAI_ParsesToolCallTurn(t *testing.T) {
	srv := mockServer(t, nil, 200, chatJSON(oaToolMsg, "tool_calls"))
	tools := []ToolDef{{Name: "scan", Description: "d", Schema: []byte(`{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}`)}}
	r, err := NewOpenAI("test-key", "some-model", srv.URL, 0).Chat(context.Background(), userHi, tools)
	require.NoError(t, err)
	require.Len(t, r.ToolCalls, 1)
	assert.Equal(t, "call_1", r.ToolCalls[0].ID)
	assert.Equal(t, "scan", r.ToolCalls[0].Name)
	assert.JSONEq(t, `{"host":"x"}`, string(r.ToolCalls[0].Args))
	assert.Equal(t, StopToolUse, r.StopReason)
}

func TestOpenAI_MapsLengthFinishToMaxTokens(t *testing.T) {
	srv := mockServer(t, nil, 200, chatJSON(`{"role":"assistant","content":"cut"}`, "length"))
	r, err := NewOpenAI("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, StopMaxTokens, r.StopReason)
}

// TestOpenAI_RetriesStarvedThinkingReply covers the thinking-model recovery: when
// the first reply is truncated by the token cap with no payload (a reasoning model
// that spent its whole budget thinking), Chat retries once with a larger budget
// and returns the recovered answer. Mirrors the empirically observed Qwen/LM Studio
// failure where reasoning_content consumes max_tokens and content comes back empty.
func TestOpenAI_RetriesStarvedThinkingReply(t *testing.T) {
	var limits []int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens           int64 `json:"max_tokens"`
			MaxCompletionTokens int64 `json:"max_completion_tokens"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		lim := body.MaxTokens
		if lim == 0 {
			lim = body.MaxCompletionTokens
		}
		limits = append(limits, lim)
		w.Header().Set("Content-Type", "application/json")
		if len(limits) == 1 {
			// First call: starved thinking reply — truncated, empty content, no tools.
			_, _ = w.Write([]byte(chatJSON(`{"role":"assistant","content":""}`, "length")))
			return
		}
		// Retry with the larger budget: the real answer fits.
		_, _ = w.Write([]byte(chatJSON(`{"role":"assistant","content":"{\"approve_all\":true}"}`, "stop")))
	}))
	t.Cleanup(srv.Close)

	r, err := NewOpenAICompatible("k", "qwen-thinking", srv.URL, 2048).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, `{"approve_all":true}`, r.Text)
	assert.Equal(t, StopEndTurn, r.StopReason)
	require.Len(t, limits, 2, "expected exactly one recovery retry")
	assert.Equal(t, int64(2048), limits[0])
	assert.Greater(t, limits[1], limits[0], "retry must escalate the token budget")
}

// TestOpenAI_NoRetryWhenMaxTokensUnset proves the recovery retry is gated on a
// configured cap: with maxTokens=0 (server default) a truncated empty reply is
// returned as-is, never retried (nothing to escalate to).
func TestOpenAI_NoRetryWhenMaxTokensUnset(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(chatJSON(`{"role":"assistant","content":""}`, "length")))
	}))
	t.Cleanup(srv.Close)
	r, err := NewOpenAICompatible("k", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, StopMaxTokens, r.StopReason)
	assert.Equal(t, 1, calls, "no retry when there is no configured cap to escalate")
}

func TestOpenAI_ReplayReconstructsHistory(t *testing.T) {
	var bodies []string
	srv := mockServer(t, &bodies, 200, chatJSON(oaToolMsg, "tool_calls"))
	p := NewOpenAI("test-key", "some-model", srv.URL, 0)
	tools := []ToolDef{{Name: "scan", Description: "d", Schema: []byte(`{"type":"object","properties":{"host":{"type":"string"}}}`)}}
	hist := []Message{{Role: "system", Text: "be careful"}, {Role: "user", Text: "go"}}
	r, err := p.Chat(context.Background(), hist, tools)
	require.NoError(t, err)

	hist = append(hist,
		Message{Role: "assistant", ToolCalls: r.ToolCalls, Native: r.Native},
		Message{Role: "tool", ToolCallID: "call_1", Text: "open ports: 22"})
	_, err = p.Chat(context.Background(), hist, tools)
	require.NoError(t, err)
	require.Len(t, bodies, 2)

	var req struct {
		Model    string `json:"model"`
		Messages []struct {
			Role       string `json:"role"`
			Content    any    `json:"content"`
			ToolCallID string `json:"tool_call_id"`
			ToolCalls  []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"messages"`
		Tools []struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tools"`
	}
	require.NoError(t, json.Unmarshal([]byte(bodies[1]), &req))
	assert.Equal(t, "some-model", req.Model)
	require.Len(t, req.Messages, 4)
	assert.Equal(t, "system", req.Messages[0].Role)
	assert.Equal(t, "user", req.Messages[1].Role)
	asst := req.Messages[2]
	assert.Equal(t, "assistant", asst.Role)
	require.Len(t, asst.ToolCalls, 1)
	assert.Equal(t, "call_1", asst.ToolCalls[0].ID)
	assert.Equal(t, "scan", asst.ToolCalls[0].Function.Name)
	assert.JSONEq(t, `{"host":"x"}`, asst.ToolCalls[0].Function.Arguments)
	tool := req.Messages[3]
	assert.Equal(t, "tool", tool.Role)
	assert.Equal(t, "call_1", tool.ToolCallID)
	assert.Equal(t, "open ports: 22", tool.Content)
	require.Len(t, req.Tools, 1)
	assert.Equal(t, "scan", req.Tools[0].Function.Name)
}

func TestOpenAI_ReplayFallbackWithoutNative(t *testing.T) {
	var bodies []string
	srv := mockServer(t, &bodies, 200, chatJSON(`{"role":"assistant","content":"ok"}`, "stop"))
	hist := []Message{{Role: "user", Text: "go"},
		{Role: "assistant", Text: "calling", ToolCalls: []ToolCall{{ID: "c9", Name: "scan", Args: []byte(`{"host":"y"}`)}}},
		{Role: "tool", ToolCallID: "c9", Text: "r"}}
	_, err := NewOpenAI("test-key", "m", srv.URL, 0).Chat(context.Background(), hist, nil)
	require.NoError(t, err)
	assert.Contains(t, bodies[0], `"tool_calls"`)
	assert.Contains(t, bodies[0], `"c9"`)
}

func TestOpenAI_ContextLengthMapsToProviderLimit(t *testing.T) {
	srv := mockServer(t, nil, 400, `{"error":{"message":"maximum context length exceeded","type":"invalid_request_error","code":"context_length_exceeded"}}`)
	_, err := NewOpenAI("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrProviderLimit)
}

func TestOpenAI_ErrorDoesNotLeakKey(t *testing.T) {
	srv := mockServer(t, nil, 400, `{"error":{"message":"bad request","type":"invalid_request_error"}}`)
	_, err := NewOpenAI("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "test-key")
}

func TestOpenAI_RateLimit429MapsToProviderLimit(t *testing.T) {
	srv := mockServer(t, nil, 429, `{"error":{"message":"Rate limit reached for requests","type":"requests","code":"rate_limit_exceeded"}}`)
	_, err := NewOpenAI("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.ErrorIs(t, err, ErrProviderLimit)
	assert.NotContains(t, err.Error(), "test-key")
}

func TestOpenAI_AuthErrorStaysHardError(t *testing.T) {
	srv := mockServer(t, nil, 401, `{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"}}`)
	_, err := NewOpenAI("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrProviderLimit)
	assert.NotContains(t, err.Error(), "test-key")
}

// TestOpenAI_EmptyKeyDoesNotSendAmbientCloudKey proves I3: the NDA headline
// guarantee. With OPENAI_API_KEY set in the ambient environment, constructing a
// provider with an empty apiKey against a local base URL must NOT let that
// ambient cloud key ride to the local endpoint. This pins the SDK option
// ordering (our explicit WithAPIKey("") overrides the env default) so a future
// SDK bump cannot silently break fail-closed behavior.
func TestOpenAI_EmptyKeyDoesNotSendAmbientCloudKey(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "ambient-cloud-key")
	srv, cap := newCapServer(t, chatJSON(`{"role":"assistant","content":"ok"}`, "stop"))
	_, err := NewOpenAI("", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	auth := cap.hdr.Get("Authorization")
	assert.NotContains(t, auth, "ambient-cloud-key", "ambient cloud key rode to the local endpoint")
	// WithAPIKey("") sets the header to "Bearer " (empty key); HTTP transport may
	// trim the trailing space. Any of these forms carries no credential.
	assert.Contains(t, []string{"", "Bearer", "Bearer "}, auth, "Authorization must carry no credential, got %q", auth)
}

// TestOpenAICompatible_SuppressesCloudIdentityHeaders proves M5: the local
// openai-compatible provider strips the cloud-identifying OpenAI-Organization /
// OpenAI-Project headers the SDK picks up from the ambient environment, while
// the plain cloud NewOpenAI leaves them intact.
func TestOpenAICompatible_SuppressesCloudIdentityHeaders(t *testing.T) {
	t.Setenv("OPENAI_ORG_ID", "org-secret")
	t.Setenv("OPENAI_PROJECT_ID", "proj-secret")

	srv, cap := newCapServer(t, chatJSON(`{"role":"assistant","content":"ok"}`, "stop"))
	_, err := NewOpenAICompatible("", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Empty(t, cap.hdr.Get("OpenAI-Organization"), "org header leaked to local endpoint")
	assert.Empty(t, cap.hdr.Get("OpenAI-Project"), "project header leaked to local endpoint")

	// Control: the cloud constructor must still forward ambient identity headers.
	srv2, cap2 := newCapServer(t, chatJSON(`{"role":"assistant","content":"ok"}`, "stop"))
	_, err = NewOpenAI("k", "m", srv2.URL, 0).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, "org-secret", cap2.hdr.Get("OpenAI-Organization"))
	assert.Equal(t, "proj-secret", cap2.hdr.Get("OpenAI-Project"))
}

// TestOpenAI_MaxTokensReachesRequest proves I2 for OpenAI: a configured
// maxTokens reaches the request body. Cloud sends max_completion_tokens; the
// local compatible provider sends the legacy max_tokens field.
func TestOpenAI_MaxTokensReachesRequest(t *testing.T) {
	srv, cap := newCapServer(t, chatJSON(`{"role":"assistant","content":"ok"}`, "stop"))
	_, err := NewOpenAI("k", "m", srv.URL, 4096).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Contains(t, cap.body, `"max_completion_tokens":4096`)
	assert.NotContains(t, cap.body, `"max_tokens"`)

	srv2, cap2 := newCapServer(t, chatJSON(`{"role":"assistant","content":"ok"}`, "stop"))
	_, err = NewOpenAICompatible("", "m", srv2.URL, 2048).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Contains(t, cap2.body, `"max_tokens":2048`)
	assert.NotContains(t, cap2.body, `"max_completion_tokens"`)

	// Unset (0) leaves both fields off, deferring to the server default.
	srv3, cap3 := newCapServer(t, chatJSON(`{"role":"assistant","content":"ok"}`, "stop"))
	_, err = NewOpenAICompatible("", "m", srv3.URL, 0).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.NotContains(t, cap3.body, `"max_tokens"`)
	assert.NotContains(t, cap3.body, `"max_completion_tokens"`)
}
