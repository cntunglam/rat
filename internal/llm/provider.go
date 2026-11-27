// Package llm defines the pluggable LLM provider seam used by the agent loop.
package llm

import (
	"context"
	"encoding/json"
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
}

// Response is a model reply: free text and/or tool calls.
type Response struct {
	Text      string
	ToolCalls []ToolCall
}

// Provider is a tool-calling chat model.
type Provider interface {
	Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Response, error)
}
