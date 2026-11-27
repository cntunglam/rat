package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

const (
	defaultAnthropicModel     = "claude-opus-5-5"
	defaultAnthropicMaxTokens = 8192
)

// AnthropicProvider is a Provider backed by the Anthropic Messages API.
type AnthropicProvider struct {
	client    anthropic.Client
	model     string
	maxTokens int64
}

// NewAnthropic builds a provider. baseURL is optional (used by tests and to
// point Anthropic at a proxy). maxTokens <= 0 falls back to the built-in
// default, so callers may pass an unset config value through unchanged.
func NewAnthropic(apiKey, model, baseURL string, maxTokens int) *AnthropicProvider {
	opts := []option.RequestOption{option.WithAPIKey(apiKey)}
	if baseURL != "" {
		opts = append(opts, option.WithBaseURL(baseURL))
	}
	if model == "" {
		model = defaultAnthropicModel
	}
	mt := int64(maxTokens)
	if mt <= 0 {
		mt = defaultAnthropicMaxTokens
	}
	return &AnthropicProvider{
		client:    anthropic.NewClient(opts...),
		model:     model,
		maxTokens: mt,
	}
}

// Chat implements Provider.
func (p *AnthropicProvider) Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Response, error) {
	adaptive := anthropic.ThinkingConfigAdaptiveParam{}
	params := anthropic.MessageNewParams{
		Model:     anthropic.Model(p.model),
		MaxTokens: p.maxTokens,
		Thinking:  anthropic.ThinkingConfigParamUnion{OfAdaptive: &adaptive},
	}
	// lastToolResultIdx tracks the index of the most recently appended
	// user message that carries tool_result blocks, so parallel tool_results
	// answering the same assistant turn coalesce into ONE user message (the
	// Messages API expects all tool_results for a turn in a single user turn)
	// rather than several consecutive user messages.
	lastToolResultIdx := -1
	for _, m := range msgs {
		if m.Role != "tool" {
			lastToolResultIdx = -1
		}
		switch m.Role {
		case "system":
			params.System = append(params.System, anthropic.TextBlockParam{Text: m.Text})
		case "user":
			params.Messages = append(params.Messages, anthropic.NewUserMessage(anthropic.NewTextBlock(m.Text)))
		case "tool":
			// A failed tool run is surfaced to the model as text prefixed
			// "error: " (the agent's convention); flag it as is_error so the
			// model sees the result as an error, not ordinary output.
			isErr := strings.HasPrefix(m.Text, "error: ")
			block := anthropic.NewToolResultBlock(m.ToolCallID, m.Text, isErr)
			if lastToolResultIdx >= 0 {
				u := params.Messages[lastToolResultIdx].OfUser
				u.Content = append(u.Content, block)
			} else {
				params.Messages = append(params.Messages, anthropic.NewUserMessage(block))
				lastToolResultIdx = len(params.Messages) - 1
			}
		case "assistant":
			if mp, ok := m.Native.(anthropic.MessageParam); ok {
				params.Messages = append(params.Messages, mp)
				continue
			}
			var blocks []anthropic.ContentBlockParamUnion
			if m.Text != "" {
				blocks = append(blocks, anthropic.NewTextBlock(m.Text))
			}
			for _, tc := range m.ToolCalls {
				var input any = map[string]any{}
				if len(tc.Args) > 0 {
					input = json.RawMessage(tc.Args)
				}
				blocks = append(blocks, anthropic.NewToolUseBlock(tc.ID, input, tc.Name))
			}
			if len(blocks) > 0 {
				params.Messages = append(params.Messages, anthropic.NewAssistantMessage(blocks...))
			}
		}
	}
	for _, td := range tools {
		tp, err := toolParam(td)
		if err != nil {
			return Response{}, err
		}
		params.Tools = append(params.Tools, anthropic.ToolUnionParam{OfTool: &tp})
	}

	resp, err := p.client.Messages.New(ctx, params)
	if err != nil {
		return Response{}, wrapAnthropicErr(err)
	}

	out := Response{
		StopReason: mapStop(resp.StopReason),
		Usage:      Usage{InputTokens: int(resp.Usage.InputTokens), OutputTokens: int(resp.Usage.OutputTokens)},
		Native:     resp.ToParam(),
	}
	var text strings.Builder
	for _, block := range resp.Content {
		switch v := block.AsAny().(type) {
		case anthropic.TextBlock:
			text.WriteString(v.Text)
		case anthropic.ToolUseBlock:
			out.ToolCalls = append(out.ToolCalls, ToolCall{ID: v.ID, Name: v.Name, Args: json.RawMessage(v.Input)})
		}
	}
	out.Text = text.String()
	return out, nil
}

func toolParam(td ToolDef) (anthropic.ToolParam, error) {
	schema := anthropic.ToolInputSchemaParam{}
	if len(td.Schema) > 0 {
		var raw map[string]any
		if err := json.Unmarshal(td.Schema, &raw); err != nil {
			return anthropic.ToolParam{}, fmt.Errorf("anthropic: invalid schema for tool %q: %w", td.Name, err)
		}
		if props, ok := raw["properties"]; ok {
			schema.Properties = props
		}
		if req, ok := raw["required"].([]any); ok {
			for _, r := range req {
				if s, ok := r.(string); ok {
					schema.Required = append(schema.Required, s)
				}
			}
		}
		delete(raw, "type")
		delete(raw, "properties")
		delete(raw, "required")
		if len(raw) > 0 {
			schema.ExtraFields = raw
		}
	}
	tp := anthropic.ToolParam{Name: td.Name, InputSchema: schema}
	if td.Description != "" {
		tp.Description = anthropic.String(td.Description)
	}
	return tp, nil
}

func mapStop(s anthropic.StopReason) string {
	switch s {
	case anthropic.StopReasonEndTurn, anthropic.StopReasonStopSequence:
		return StopEndTurn
	case anthropic.StopReasonToolUse:
		return StopToolUse
	case anthropic.StopReasonMaxTokens:
		return StopMaxTokens
	case anthropic.StopReasonRefusal:
		return StopRefusal
	default:
		return StopOther
	}
}

// wrapAnthropicErr returns a clean error. It never echoes the client, request
// or headers, so the API key cannot leak.
func wrapAnthropicErr(err error) error {
	var apierr *anthropic.Error
	if errors.As(err, &apierr) {
		var body struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal([]byte(apierr.RawJSON()), &body)
		msg := body.Error.Message
		low := strings.ToLower(msg)
		if apierr.StatusCode == 400 && (strings.Contains(low, "too long") ||
			strings.Contains(low, "context window") || strings.Contains(low, "context length")) {
			return fmt.Errorf("%w: %s", ErrProviderLimit, msg)
		}
		// Rate-limit (429) and overloaded (Anthropic's 529) are recoverable limits,
		// not hard failures, so the agent stops cleanly rather than crashing. Auth
		// (401/403) and other validation 400s fall through to the generic hard error.
		if apierr.StatusCode == 429 || apierr.StatusCode == 529 ||
			strings.Contains(low, "rate limit") || strings.Contains(low, "too many requests") ||
			strings.Contains(low, "overloaded") || strings.Contains(low, "quota") {
			return fmt.Errorf("%w: %s", ErrProviderLimit, msg)
		}
		return fmt.Errorf("anthropic: API error (status %d): %s", apierr.StatusCode, msg)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("anthropic: request aborted: %w", err)
	}
	// Non-API transport failures (connection refused, DNS, *url.Error) carry no
	// API key, so wrapping the cause is leak-safe and preserves the reason the
	// request failed. The typed API-error path above is built from status+message
	// only and must stay that way.
	return fmt.Errorf("anthropic: request failed: %w", err)
}
