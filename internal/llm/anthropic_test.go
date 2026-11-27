package llm

import (
	"context"
	"encoding/json"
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
	p := NewAnthropic("test-key", "claude-opus-5-5", srv.URL, 0)
	r, err := p.Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, "hello", r.Text)
	assert.Equal(t, StopEndTurn, r.StopReason)
	assert.Equal(t, Usage{InputTokens: 11, OutputTokens: 7}, r.Usage)
	assert.NotNil(t, r.Native)
}

func TestAnthropic_ParsesToolCallTurn(t *testing.T) {
	srv := mockServer(t, nil, 200, msgJSON(`[{"type":"tool_use","id":"tu_1","name":"scan","input":{"host":"x"}}]`, "tool_use"))
	p := NewAnthropic("test-key", "", srv.URL, 0)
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
	r, err := NewAnthropic("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.NoError(t, err)
	assert.Equal(t, StopMaxTokens, r.StopReason)
}

func TestAnthropic_ReplayReconstructsHistory(t *testing.T) {
	var bodies []string
	srv := mockServer(t, &bodies, 200, msgJSON(`[{"type":"tool_use","id":"tu_1","name":"scan","input":{"host":"x"}}]`, "tool_use"))
	p := NewAnthropic("test-key", "claude-opus-5-5", srv.URL, 0)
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
	_, err := NewAnthropic("test-key", "m", srv.URL, 0).Chat(context.Background(), hist, nil)
	require.NoError(t, err)
	assert.Contains(t, bodies[0], `"id":"tu_9"`)
	assert.Contains(t, bodies[0], `"tool_use_id":"tu_9"`)
}

func TestAnthropic_ErrorDoesNotLeakKey(t *testing.T) {
	srv := mockServer(t, nil, 400, `{"type":"error","error":{"type":"invalid_request_error","message":"bad request"}}`)
	_, err := NewAnthropic("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "test-key")
	assert.NotErrorIs(t, err, ErrProviderLimit)
}

// TestAnthropic_ReplaysThinkingBlockVerbatimViaNative proves I4: a thinking
// block (with signature) from an assistant turn is replayed VERBATIM in the next
// request. The provider's Chat extracts only text and tool_use into
// Text/ToolCalls, so the Text+ToolCalls fallback path cannot reproduce a
// thinking block; a pass here can therefore only come from the Native
// resp.ToParam() round-trip. The negative control pins that isolation.
func TestAnthropic_ReplaysThinkingBlockVerbatimViaNative(t *testing.T) {
	var bodies []string
	content := `[{"type":"thinking","thinking":"deep reasoning here","signature":"sig-abc-123"},` +
		`{"type":"tool_use","id":"tu_1","name":"scan","input":{"host":"x"}}]`
	srv := mockServer(t, &bodies, 200, msgJSON(content, "tool_use"))
	p := NewAnthropic("test-key", "m", srv.URL, 0)

	hist := []Message{{Role: "user", Text: "go"}}
	r, err := p.Chat(context.Background(), hist, nil)
	require.NoError(t, err)
	require.NotNil(t, r.Native)
	require.Len(t, r.ToolCalls, 1)
	require.Empty(t, r.Text, "thinking is not text; Text must be empty so only Native can carry it")

	hist = append(hist,
		Message{Role: "assistant", Text: r.Text, ToolCalls: r.ToolCalls, Native: r.Native},
		Message{Role: "tool", ToolCallID: "tu_1", Text: "open ports: 22"})
	_, err = p.Chat(context.Background(), hist, nil)
	require.NoError(t, err)
	require.Len(t, bodies, 2)
	b := bodies[1]
	assert.Contains(t, b, `"type":"thinking"`)
	assert.Contains(t, b, `"thinking":"deep reasoning here"`)
	assert.Contains(t, b, `"signature":"sig-abc-123"`)

	// Isolation control: the same turn replayed WITHOUT Native (fallback path)
	// cannot reproduce the thinking block or its signature.
	var fbBodies []string
	srv2 := mockServer(t, &fbBodies, 200, msgJSON(`[{"type":"text","text":"ok"}]`, "end_turn"))
	fbHist := []Message{{Role: "user", Text: "go"},
		{Role: "assistant", Text: r.Text, ToolCalls: r.ToolCalls}, // Native omitted
		{Role: "tool", ToolCallID: "tu_1", Text: "open ports: 22"}}
	_, err = NewAnthropic("test-key", "m", srv2.URL, 0).Chat(context.Background(), fbHist, nil)
	require.NoError(t, err)
	assert.NotContains(t, fbBodies[0], "sig-abc-123", "fallback path must not reproduce the thinking signature")
	assert.NotContains(t, fbBodies[0], `"type":"thinking"`)
}

// TestAnthropic_CoalescesParallelToolResultsWithErrorFlag proves M3 and M2:
// parallel tool_results answering one assistant turn coalesce into a SINGLE user
// message holding both tool_result blocks, and a failed tool result (text
// prefixed "error: ") carries is_error:true while a successful one does not.
func TestAnthropic_CoalescesParallelToolResultsWithErrorFlag(t *testing.T) {
	var bodies []string
	srv := mockServer(t, &bodies, 200, msgJSON(`[{"type":"text","text":"ok"}]`, "end_turn"))
	hist := []Message{
		{Role: "user", Text: "go"},
		{Role: "assistant", ToolCalls: []ToolCall{
			{ID: "t1", Name: "scan", Args: []byte(`{"host":"a"}`)},
			{ID: "t2", Name: "scan", Args: []byte(`{"host":"b"}`)},
		}},
		{Role: "tool", ToolCallID: "t1", Text: "open ports: 22"},
		{Role: "tool", ToolCallID: "t2", Text: "error: scan failed"},
	}
	_, err := NewAnthropic("test-key", "m", srv.URL, 0).Chat(context.Background(), hist, nil)
	require.NoError(t, err)
	require.Len(t, bodies, 1)

	var req struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	require.NoError(t, json.Unmarshal([]byte(bodies[0]), &req))

	type block struct {
		Type      string `json:"type"`
		ToolUseID string `json:"tool_use_id"`
		IsError   *bool  `json:"is_error"`
	}
	toolResultMsgs := 0
	byID := map[string]*bool{}
	for _, m := range req.Messages {
		if m.Role != "user" {
			continue
		}
		var blocks []block
		if json.Unmarshal(m.Content, &blocks) != nil {
			continue // string content (plain user text)
		}
		var hasToolResult bool
		for _, bl := range blocks {
			if bl.Type == "tool_result" {
				hasToolResult = true
				byID[bl.ToolUseID] = bl.IsError
			}
		}
		if hasToolResult {
			toolResultMsgs++
			// All tool_results for the turn must be in this one message.
			require.Len(t, blocks, 2, "both tool_results must coalesce into one user message")
		}
	}
	assert.Equal(t, 1, toolResultMsgs, "parallel tool_results must not become separate user messages")
	require.Contains(t, byID, "t1")
	require.Contains(t, byID, "t2")
	assert.True(t, byID["t2"] != nil && *byID["t2"], "failed tool_result must set is_error:true")
	assert.True(t, byID["t1"] == nil || !*byID["t1"], "successful tool_result must not set is_error:true")
}

func TestAnthropic_PromptTooLongIsProviderLimit(t *testing.T) {
	srv := mockServer(t, nil, 400, `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 250000 tokens > 200000 maximum"}}`)
	_, err := NewAnthropic("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.ErrorIs(t, err, ErrProviderLimit)
	assert.False(t, strings.Contains(err.Error(), "test-key"))
}

func TestChat_RateLimit429MapsToProviderLimit(t *testing.T) {
	srv := mockServer(t, nil, 429, `{"type":"error","error":{"type":"rate_limit_error","message":"Number of requests has exceeded your rate limit"}}`)
	_, err := NewAnthropic("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.ErrorIs(t, err, ErrProviderLimit)
	assert.NotContains(t, err.Error(), "test-key")
}

func TestAnthropic_Overloaded529MapsToProviderLimit(t *testing.T) {
	srv := mockServer(t, nil, 529, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`)
	_, err := NewAnthropic("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.ErrorIs(t, err, ErrProviderLimit)
}

func TestChat_AuthErrorStaysHardError(t *testing.T) {
	srv := mockServer(t, nil, 401, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
	_, err := NewAnthropic("test-key", "m", srv.URL, 0).Chat(context.Background(), userHi, nil)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrProviderLimit)
	assert.NotContains(t, err.Error(), "test-key")
}
