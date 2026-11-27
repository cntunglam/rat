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

// NewAnthropic builds a provider. baseURL is optional (used by tests).
func NewAnthropic(apiKey, model, baseURL string) *AnthropicProvider {
	opts := []option.RequestOption{option.WithAPIKey(apiKey)}
	if baseURL != "" {
		opts = append(opts, option.WithBaseURL(baseURL))
	}
	if model == "" {
		model = defaultAnthropicModel
	}
	return &AnthropicProvider{
		client:    anthropic.NewClient(opts...),
		model:     model,
		maxTokens: defaultAnthropicMaxTokens,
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
	for _, m := range msgs {
		switch m.Role {
		case "system":
			params.System = append(params.System, anthropic.TextBlockParam{Text: m.Text})
		case "user":
			params.Messages = append(params.Messages, anthropic.NewUserMessage(anthropic.NewTextBlock(m.Text)))
		case "tool":
			params.Messages = append(params.Messages,
				anthropic.NewUserMessage(anthropic.NewToolResultBlock(m.ToolCallID, m.Text, false)))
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
		return fmt.Errorf("anthropic: API error (status %d): %s", apierr.StatusCode, msg)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("anthropic: request aborted: %w", err)
	}
	return errors.New("anthropic: request failed")
}
