package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/openai/openai-go"
	"github.com/openai/openai-go/option"
	"github.com/openai/openai-go/shared"
)

// OpenAIProvider is a Provider backed by an OpenAI-compatible chat-completions
// endpoint (OpenAI itself, or a local/self-hosted server via baseURL).
type OpenAIProvider struct {
	client openai.Client
	model  string
}

// NewOpenAI builds a provider. apiKey may be empty for local servers; baseURL is
// applied when set (the factory requires it for local use).
func NewOpenAI(apiKey, model, baseURL string) *OpenAIProvider {
	opts := []option.RequestOption{option.WithAPIKey(apiKey)}
	if baseURL != "" {
		opts = append(opts, option.WithBaseURL(baseURL))
	}
	return &OpenAIProvider{client: openai.NewClient(opts...), model: model}
}

// Chat implements Provider.
func (p *OpenAIProvider) Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Response, error) {
	params := openai.ChatCompletionNewParams{Model: openai.ChatModel(p.model)}
	for _, m := range msgs {
		switch m.Role {
		case "system":
			params.Messages = append(params.Messages, openai.SystemMessage(m.Text))
		case "user":
			params.Messages = append(params.Messages, openai.UserMessage(m.Text))
		case "tool":
			params.Messages = append(params.Messages, openai.ToolMessage(m.Text, m.ToolCallID))
		case "assistant":
			if mp, ok := m.Native.(openai.ChatCompletionMessageParamUnion); ok {
				params.Messages = append(params.Messages, mp)
				continue
			}
			asst := openai.ChatCompletionAssistantMessageParam{}
			if m.Text != "" {
				asst.Content.OfString = openai.String(m.Text)
			}
			for _, tc := range m.ToolCalls {
				args := string(tc.Args)
				if args == "" {
					args = "{}"
				}
				asst.ToolCalls = append(asst.ToolCalls, openai.ChatCompletionMessageToolCallParam{
					ID:       tc.ID,
					Function: openai.ChatCompletionMessageToolCallFunctionParam{Name: tc.Name, Arguments: args},
				})
			}
			if m.Text != "" || len(asst.ToolCalls) > 0 {
				params.Messages = append(params.Messages, openai.ChatCompletionMessageParamUnion{OfAssistant: &asst})
			}
		}
	}
	for _, td := range tools {
		fd := shared.FunctionDefinitionParam{Name: td.Name}
		if td.Description != "" {
			fd.Description = openai.String(td.Description)
		}
		if len(td.Schema) > 0 {
			var raw map[string]any
			if err := json.Unmarshal(td.Schema, &raw); err != nil {
				return Response{}, fmt.Errorf("openai: invalid schema for tool %q: %w", td.Name, err)
			}
			fd.Parameters = shared.FunctionParameters(raw)
		}
		params.Tools = append(params.Tools, openai.ChatCompletionToolParam{Function: fd})
	}

	resp, err := p.client.Chat.Completions.New(ctx, params)
	if err != nil {
		return Response{}, wrapOpenAIErr(err)
	}
	if len(resp.Choices) == 0 {
		return Response{}, errors.New("openai: response contained no choices")
	}
	ch := resp.Choices[0]
	out := Response{
		Text:       ch.Message.Content,
		StopReason: mapOpenAIStop(ch.FinishReason),
		Usage:      Usage{InputTokens: int(resp.Usage.PromptTokens), OutputTokens: int(resp.Usage.CompletionTokens)},
		Native:     ch.Message.ToParam(),
	}
	for _, tc := range ch.Message.ToolCalls {
		out.ToolCalls = append(out.ToolCalls, ToolCall{ID: tc.ID, Name: tc.Function.Name, Args: json.RawMessage(tc.Function.Arguments)})
	}
	return out, nil
}

func mapOpenAIStop(s string) string {
	switch s {
	case "stop":
		return StopEndTurn
	case "tool_calls", "function_call":
		return StopToolUse
	case "length":
		return StopMaxTokens
	case "content_filter":
		return StopRefusal
	default:
		return StopOther
	}
}

// wrapOpenAIErr returns a clean error built from status and API message only,
// so the API key (carried in request headers) cannot leak.
func wrapOpenAIErr(err error) error {
	var apierr *openai.Error
	if errors.As(err, &apierr) {
		msg := apierr.Message
		low := strings.ToLower(msg)
		if apierr.Code == "context_length_exceeded" || (apierr.StatusCode == 400 &&
			(strings.Contains(low, "context length") || strings.Contains(low, "context window") ||
				strings.Contains(low, "too long") || strings.Contains(low, "maximum context"))) {
			return fmt.Errorf("%w: %s", ErrProviderLimit, msg)
		}
		return fmt.Errorf("openai: API error (status %d): %s", apierr.StatusCode, msg)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("openai: request aborted: %w", err)
	}
	return errors.New("openai: request failed")
}
