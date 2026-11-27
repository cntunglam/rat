package llm

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFake_ReturnsScriptedResponsesInOrder(t *testing.T) {
	f := NewFake(
		Response{Text: "one"},
		Response{ToolCalls: []ToolCall{{ID: "c1", Name: "scan"}}},
	)
	var p Provider = f

	r1, err := p.Chat(context.Background(), nil, nil)
	require.NoError(t, err)
	require.Equal(t, "one", r1.Text)

	r2, err := p.Chat(context.Background(), nil, nil)
	require.NoError(t, err)
	require.Equal(t, "scan", r2.ToolCalls[0].Name)

	_, err = p.Chat(context.Background(), nil, nil)
	require.ErrorIs(t, err, ErrScriptExhausted)
}

func TestFake_RecordsCalls(t *testing.T) {
	f := NewFake(Response{Text: "a"}, Response{Text: "b"})
	tools := []ToolDef{{Name: "scan"}}
	_, _ = f.Chat(context.Background(), []Message{{Role: "user", Text: "hi"}}, tools)
	_, _ = f.Chat(context.Background(), []Message{{Role: "tool", Text: "out", ToolCallID: "c1"}}, nil)

	require.Len(t, f.Calls, 2)
	require.Equal(t, "hi", f.Calls[0].Msgs[0].Text)
	require.Equal(t, "scan", f.Calls[0].Tools[0].Name)
	require.Equal(t, "c1", f.Calls[1].Msgs[0].ToolCallID)
}

func TestFake_CancelledContext(t *testing.T) {
	f := NewFake(Response{Text: "a"})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := f.Chat(ctx, nil, nil)
	require.ErrorIs(t, err, context.Canceled)
}

func TestFake_ScriptedStopReasonAndUsageReturned(t *testing.T) {
	native := struct{ N int }{7}
	f := NewFake(Response{Text: "x", StopReason: StopMaxTokens, Usage: Usage{InputTokens: 11, OutputTokens: 5}, Native: native})
	r, err := f.Chat(context.Background(), nil, nil)
	require.NoError(t, err)
	require.Equal(t, StopMaxTokens, r.StopReason)
	require.Equal(t, Usage{InputTokens: 11, OutputTokens: 5}, r.Usage)
	require.Equal(t, native, r.Native)
}
