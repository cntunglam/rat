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
	require.Error(t, err)
}
