package llm

import (
	"context"
	"errors"
	"sync"
)

// ErrScriptExhausted is returned when Chat is called more times than scripted.
var ErrScriptExhausted = errors.New("llm: fake script exhausted")

// FakeProvider returns scripted responses in order; it never touches the network.
// Call records the arguments of one Chat call.
type Call struct {
	Msgs  []Message
	Tools []ToolDef
}

type FakeProvider struct {
	Script []Response
	// Calls records every Chat call received, for test assertions.
	Calls []Call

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
	f.Calls = append(f.Calls, Call{Msgs: append([]Message(nil), msgs...), Tools: append([]ToolDef(nil), tools...)})
	if f.i >= len(f.Script) {
		return Response{}, ErrScriptExhausted
	}
	r := f.Script[f.i]
	f.i++
	return r, nil
}
