// Package llm defines the pluggable LLM provider seam used by the agent loop.
package llm

import (
	"context"
	"encoding/json"
	"errors"
)

// ToolDef describes a tool the model may call.
type ToolDef struct {
	Name        string
	Description string
	Schema      json.RawMessage
}

// ToolCall is a model request to invoke a tool.
type ToolCall struct {
	ID   string
	Name string
	Args json.RawMessage
}

// Message is one conversation turn. Role is system, user, assistant or tool.
type Message struct {
	Role       string
	Text       string
	ToolCallID string
	// ToolCalls are the tool requests of an assistant turn.
	ToolCalls []ToolCall
	// Native is an opaque provider-specific handle (e.g. the raw assistant
	// turn) round-tripped unchanged so providers can replay it faithfully.
	Native any
}

// Response is a model reply: free text and/or tool calls.
type Response struct {
	Text      string
	ToolCalls []ToolCall
	// StopReason is one of the Stop* constants; empty means unreported.
	StopReason string
	// Usage is the provider-reported token usage; zero means unreported.
	Usage Usage
	// Native is an opaque provider-specific handle for this assistant turn.
	Native any
}

// Usage is provider-reported token accounting for one Chat call.
type Usage struct {
	InputTokens, OutputTokens int
}

// Normalized stop reasons reported in Response.StopReason.
const (
	StopEndTurn   = "end_turn"
	StopToolUse   = "tool_use"
	StopMaxTokens = "max_tokens"
	StopRefusal   = "refusal"
	StopOther     = "other"
)

// ErrProviderLimit is returned by providers for context-window overflow or
// another unrecoverable limit; the agent stops cleanly on it.
var ErrProviderLimit = errors.New("llm: provider context/limit reached")

// Provider is a tool-calling chat model.
type Provider interface {
	Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Response, error)
}
