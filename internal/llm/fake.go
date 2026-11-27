package llm

import (
	"context"
	"errors"
	"sync"
)

// ErrScriptExhausted is returned when Chat is called more times than scripted.
var ErrScriptExhausted = errors.New("llm: fake script exhausted")

// FakeProvider returns scripted responses in order; it never touches the network.
type FakeProvider struct {
	Script []Response

	mu sync.Mutex
	i  int
}

// NewFake builds a FakeProvider that replays resps in order.
func NewFake(resps ...Response) *FakeProvider {
	return &FakeProvider{Script: resps}
}

// Chat returns Script[i] on the i-th call.
func (f *FakeProvider) Chat(ctx context.Context, msgs []Message, tools []ToolDef) (Response, error) {
	if err := ctx.Err(); err != nil {
		return Response{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.i >= len(f.Script) {
		return Response{}, ErrScriptExhausted
	}
	r := f.Script[f.i]
	f.i++
	return r, nil
}
