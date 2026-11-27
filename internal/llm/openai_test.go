package llm

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func chatJSON(message, finish string) string {
	return `{"id":"c1","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,` +
		`"message":` + message + `,"finish_reason":"` + finish + `"}],` +
		`"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}`
}

const oaToolMsg = `{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function",` +
	`"function":{"name":"scan","arguments":"{\"host\":\"x\"}"}}]}`

func TestOpenAI_ParsesTextTurn(t *testing.T) {
	srv := mockServer(t, nil, 200, chatJSON(`{"role":"assistant","content":"hello"}`, "stop"))
	r, err := NewOpenAI("test-key", "some-model", srv.URL).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, "hello", r.Text)
	assert.Equal(t, StopEndTurn, r.StopReason)
	assert.Equal(t, Usage{InputTokens: 11, OutputTokens: 7}, r.Usage)
	assert.NotNil(t, r.Native)
}

func TestOpenAI_ParsesToolCallTurn(t *testing.T) {
	srv := mockServer(t, nil, 200, chatJSON(oaToolMsg, "tool_calls"))
	tools := []ToolDef{{Name: "scan", Description: "d", Schema: []byte(`{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}`)}}
	r, err := NewOpenAI("test-key", "some-model", srv.URL).Chat(context.Background(), userHi, tools)
	require.NoError(t, err)
	require.Len(t, r.ToolCalls, 1)
	assert.Equal(t, "call_1", r.ToolCalls[0].ID)
	assert.Equal(t, "scan", r.ToolCalls[0].Name)
	assert.JSONEq(t, `{"host":"x"}`, string(r.ToolCalls[0].Args))
	assert.Equal(t, StopToolUse, r.StopReason)
}

func TestOpenAI_MapsLengthFinishToMaxTokens(t *testing.T) {
	srv := mockServer(t, nil, 200, chatJSON(`{"role":"assistant","content":"cut"}`, "length"))
	r, err := NewOpenAI("test-key", "m", srv.URL).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, StopMaxTokens, r.StopReason)
}

func TestOpenAI_ReplayReconstructsHistory(t *testing.T) {
	var bodies []string
	srv := mockServer(t, &bodies, 200, chatJSON(oaToolMsg, "tool_calls"))
	p := NewOpenAI("test-key", "some-model", srv.URL)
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
	_, err := NewOpenAI("test-key", "m", srv.URL).Chat(context.Background(), hist, nil)
	require.NoError(t, err)
	assert.Contains(t, bodies[0], `"tool_calls"`)
	assert.Contains(t, bodies[0], `"c9"`)
}

func TestOpenAI_ContextLengthMapsToProviderLimit(t *testing.T) {
	srv := mockServer(t, nil, 400, `{"error":{"message":"maximum context length exceeded","type":"invalid_request_error","code":"context_length_exceeded"}}`)
	_, err := NewOpenAI("test-key", "m", srv.URL).Chat(context.Background(), userHi, nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrProviderLimit)
}

func TestOpenAI_ErrorDoesNotLeakKey(t *testing.T) {
	srv := mockServer(t, nil, 400, `{"error":{"message":"bad request","type":"invalid_request_error"}}`)
	_, err := NewOpenAI("test-key", "m", srv.URL).Chat(context.Background(), userHi, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "test-key")
}
