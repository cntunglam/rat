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
	client    openai.Client
	model     string
	maxTokens int64
	// legacyMaxTokens selects the request field for maxTokens: local/compatible
	// servers want "max_tokens", while current OpenAI cloud models require
	// "max_completion_tokens" (they reject "max_tokens").
	legacyMaxTokens bool
}

// NewOpenAI builds a cloud OpenAI provider. apiKey may be empty for local
// servers; baseURL is applied when set. maxTokens > 0 is sent as
// max_completion_tokens; otherwise the field is left unset (server default).
func NewOpenAI(apiKey, model, baseURL string, maxTokens int) *OpenAIProvider {
	opts := []option.RequestOption{option.WithAPIKey(apiKey)}
	if baseURL != "" {
		opts = append(opts, option.WithBaseURL(baseURL))
	}
	return &OpenAIProvider{client: openai.NewClient(opts...), model: model, maxTokens: int64(maxTokens)}
}

// NewOpenAICompatible builds a provider for a local/self-hosted OpenAI-compatible
// endpoint. It strips the cloud-identifying OpenAI-Organization / OpenAI-Project
// headers (which the SDK would otherwise pick up from the ambient environment)
// so they never ride to an NDA-scoped local endpoint, and sends maxTokens > 0 as
// the legacy max_tokens field that such servers understand.
func NewOpenAICompatible(apiKey, model, baseURL string, maxTokens int) *OpenAIProvider {
	opts := []option.RequestOption{
		option.WithAPIKey(apiKey),
		option.WithHeaderDel("OpenAI-Organization"),
		option.WithHeaderDel("OpenAI-Project"),
	}
	if baseURL != "" {
		opts = append(opts, option.WithBaseURL(baseURL))
	}
	return &OpenAIProvider{client: openai.NewClient(opts...), model: model, maxTokens: int64(maxTokens), legacyMaxTokens: true}
}

// chatThinkingRetryFactor multiplies max_tokens for the single recovery retry
// when a reply is truncated with no usable payload — the signature of a
// "thinking" model whose chain-of-thought (billed against max_tokens, and
// returned in a separate field we never read) consumed the whole budget before
// any answer. Giving the answer room after the reasoning usually fixes it.
const chatThinkingRetryFactor = 4

// Chat implements Provider. It issues one completion, then — only when the reply
// was truncated by the token cap with no usable payload (no text AND no tool
// calls), which is how a thinking model starves its own answer with reasoning
// tokens — retries once with a larger budget so the answer fits after the
// reasoning. The retry is skipped when maxTokens is unset (server default), and a
// failing retry falls back to the original non-error response.
func (p *OpenAIProvider) Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Response, error) {
	resp, err := p.chatWithLimit(ctx, msgs, tools, p.maxTokens)
	if err != nil {
		return Response{}, err
	}
	if p.maxTokens > 0 && resp.StopReason == StopMaxTokens && resp.Text == "" && len(resp.ToolCalls) == 0 {
		if retry, rerr := p.chatWithLimit(ctx, msgs, tools, p.maxTokens*chatThinkingRetryFactor); rerr == nil {
			return retry, nil
		}
		// Retry failed (e.g. the larger budget exceeds the context window): keep the
		// original, non-error response so behaviour is no worse than before the fix.
	}
	return resp, nil
}

// chatWithLimit issues a single chat completion with maxTokens as the output cap
// (0 leaves the server default). It carries all request construction and response
// mapping; Chat layers the thinking-model recovery retry on top of it.
func (p *OpenAIProvider) chatWithLimit(ctx context.Context, msgs []Message, tools []ToolDef, maxTokens int64) (Response, error) {
	params := openai.ChatCompletionNewParams{Model: openai.ChatModel(p.model)}
	if maxTokens > 0 {
		if p.legacyMaxTokens {
			params.MaxTokens = openai.Int(maxTokens)
		} else {
			params.MaxCompletionTokens = openai.Int(maxTokens)
		}
	}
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
		// Rate-limit / quota exhaustion is a recoverable limit, not a hard failure,
		// so the agent stops cleanly. Auth (401/403) and other validation 400s fall
		// through to the generic hard error.
		if apierr.StatusCode == 429 || apierr.Code == "rate_limit_exceeded" ||
			apierr.Code == "insufficient_quota" ||
			strings.Contains(low, "rate limit") || strings.Contains(low, "too many requests") ||
			strings.Contains(low, "overloaded") || strings.Contains(low, "quota") {
			return fmt.Errorf("%w: %s", ErrProviderLimit, msg)
		}
		return fmt.Errorf("openai: API error (status %d): %s", apierr.StatusCode, msg)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("openai: request aborted: %w", err)
	}
	return errors.New("openai: request failed")
}
