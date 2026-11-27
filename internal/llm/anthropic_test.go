package llm

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func msgJSON(content, stop string) string {
	return `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5",` +
		`"content":` + content + `,"stop_reason":"` + stop + `","stop_sequence":null,` +
		`"usage":{"input_tokens":11,"output_tokens":7}}`
}

func mockServer(t *testing.T, bodies *[]string, status int, resp string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if bodies != nil {
			*bodies = append(*bodies, string(b))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(resp))
	}))
	t.Cleanup(srv.Close)
	return srv
}

var userHi = []Message{{Role: "user", Text: "hi"}}

func TestAnthropic_ParsesTextTurn(t *testing.T) {
	srv := mockServer(t, nil, 200, msgJSON(`[{"type":"text","text":"hello"}]`, "end_turn"))
	p := NewAnthropic("test-key", "claude-opus-5-5", srv.URL)
	r, err := p.Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, "hello", r.Text)
	assert.Equal(t, StopEndTurn, r.StopReason)
	assert.Equal(t, Usage{InputTokens: 11, OutputTokens: 7}, r.Usage)
	assert.NotNil(t, r.Native)
}

func TestAnthropic_ParsesToolCallTurn(t *testing.T) {
	srv := mockServer(t, nil, 200, msgJSON(`[{"type":"tool_use","id":"tu_1","name":"scan","input":{"host":"x"}}]`, "tool_use"))
	p := NewAnthropic("test-key", "", srv.URL)
	tools := []ToolDef{{Name: "scan", Description: "d", Schema: []byte(`{"type":"object","properties":{"host":{"type":"string"}},"required":["host"]}`)}}
	r, err := p.Chat(context.Background(), userHi, tools)
	require.NoError(t, err)
	require.Len(t, r.ToolCalls, 1)
	assert.Equal(t, "tu_1", r.ToolCalls[0].ID)
	assert.Equal(t, "scan", r.ToolCalls[0].Name)
	assert.JSONEq(t, `{"host":"x"}`, string(r.ToolCalls[0].Args))
	assert.Equal(t, StopToolUse, r.StopReason)
}

func TestAnthropic_MapsMaxTokensStop(t *testing.T) {
	srv := mockServer(t, nil, 200, msgJSON(`[{"type":"text","text":"cut"}]`, "max_tokens"))
	r, err := NewAnthropic("test-key", "m", srv.URL).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, StopMaxTokens, r.StopReason)
}

func TestAnthropic_ReplayReconstructsHistory(t *testing.T) {
	var bodies []string
	srv := mockServer(t, &bodies, 200, msgJSON(`[{"type":"tool_use","id":"tu_1","name":"scan","input":{"host":"x"}}]`, "tool_use"))
	p := NewAnthropic("test-key", "claude-opus-5-5", srv.URL)
	hist := []Message{{Role: "system", Text: "be careful"}, {Role: "user", Text: "go"}}
	r, err := p.Chat(context.Background(), hist, nil)
	require.NoError(t, err)

	hist = append(hist,
		Message{Role: "assistant", ToolCalls: r.ToolCalls, Native: r.Native},
		Message{Role: "tool", ToolCallID: "tu_1", Text: "open ports: 22"})
	_, err = p.Chat(context.Background(), hist, nil)
	require.NoError(t, err)

	require.Len(t, bodies, 2)
	b := bodies[1]
	assert.Contains(t, b, "be careful")
	assert.Contains(t, b, `"type":"tool_use"`)
	assert.Contains(t, b, `"id":"tu_1"`)
	assert.Contains(t, b, `"type":"tool_result"`)
	assert.Contains(t, b, `"tool_use_id":"tu_1"`)
	assert.Contains(t, b, "open ports: 22")
	assert.Contains(t, b, `"adaptive"`)
}

func TestAnthropic_ReplayFallbackWithoutNative(t *testing.T) {
	var bodies []string
	srv := mockServer(t, &bodies, 200, msgJSON(`[{"type":"text","text":"ok"}]`, "end_turn"))
	hist := []Message{{Role: "user", Text: "go"},
		{Role: "assistant", Text: "calling", ToolCalls: []ToolCall{{ID: "tu_9", Name: "scan", Args: []byte(`{"host":"y"}`)}}},
		{Role: "tool", ToolCallID: "tu_9", Text: "res"}}
	_, err := NewAnthropic("test-key", "m", srv.URL).Chat(context.Background(), hist, nil)
	require.NoError(t, err)
	assert.Contains(t, bodies[0], `"id":"tu_9"`)
	assert.Contains(t, bodies[0], `"tool_use_id":"tu_9"`)
}

func TestAnthropic_ErrorDoesNotLeakKey(t *testing.T) {
	srv := mockServer(t, nil, 400, `{"type":"error","error":{"type":"invalid_request_error","message":"bad request"}}`)
	_, err := NewAnthropic("test-key", "m", srv.URL).Chat(context.Background(), userHi, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "test-key")
	assert.NotErrorIs(t, err, ErrProviderLimit)
}

func TestAnthropic_PromptTooLongIsProviderLimit(t *testing.T) {
	srv := mockServer(t, nil, 400, `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 250000 tokens > 200000 maximum"}}`)
	_, err := NewAnthropic("test-key", "m", srv.URL).Chat(context.Background(), userHi, nil)
	require.ErrorIs(t, err, ErrProviderLimit)
	assert.False(t, strings.Contains(err.Error(), "test-key"))
}
