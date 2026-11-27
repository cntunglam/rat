package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/llm"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/lamcao/aipentest/internal/recon"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const rawToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlc2ln"

type env struct {
	srv   *httptest.Server
	eng   *httpengine.Engine
	store *finding.Store
}

func setup(t *testing.T, maxReq int) env {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"owner":"alice","note":"private order 1234"}`))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	accts := []config.Account{{ID: "alice", Role: "user", BearerToken: rawToken}, {ID: "bob", Role: "user", BearerToken: "bobtoken"}}
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	return env{srv, httpengine.New(accts, pol, maxReq), finding.NewStore()}
}

func (e env) agent(p llm.Provider, b config.Budgets) *Agent {
	return New(p, e.eng, e.store, recon.Surface{}, []config.Account{{ID: "alice"}, {ID: "bob"}}, b)
}

func call(id, name string, args any) llm.ToolCall {
	b, _ := json.Marshal(args)
	return llm.ToolCall{ID: id, Name: name, Args: b}
}

func compareCall(e env) llm.ToolCall {
	return call("1", "compare_access", map[string]string{"owner_id": "alice", "other_id": "bob", "url": e.srv.URL + "/orders/1"})
}

func recordCall(e env) llm.ToolCall {
	return call("2", "record_finding", finding.Finding{Title: "IDOR", Class: "bola", Severity: "high", Endpoint: e.srv.URL + "/orders/1", Consequence: "c", Remediation: "r"})
}

func TestRun_ScriptedCompareThenRecordProducesFinding(t *testing.T) {
	e := setup(t, 20)
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{compareCall(e)}},
		llm.Response{ToolCalls: []llm.ToolCall{recordCall(e)}},
		llm.Response{Text: "done"},
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	require.Len(t, e.store.List(), 1)
	assert.Equal(t, "IDOR", e.store.List()[0].Title)
	assert.NotEmpty(t, e.store.List()[0].Evidence)
}

func TestRun_StopsOnEmptyToolCalls(t *testing.T) {
	e := setup(t, 20)
	p := llm.NewFake(llm.Response{Text: "nothing to do"})
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	assert.Len(t, p.Calls, 1)
	assert.Empty(t, e.store.List())
}

func TestRun_TerminatesOnRequestBudgetAndKeepsPartialFindings(t *testing.T) {
	e := setup(t, 1) // compare_access needs 2 requests
	e.store.Add(finding.Finding{Title: "partial"})
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{compareCall(e)}},
		llm.Response{ToolCalls: []llm.ToolCall{recordCall(e)}}, // must never be reached
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	assert.Len(t, p.Calls, 1)
	require.Len(t, e.store.List(), 1)
	assert.Equal(t, "partial", e.store.List()[0].Title)
}

func TestRun_TerminatesOnTokenBudget(t *testing.T) {
	e := setup(t, 20)
	p := llm.NewFake(llm.Response{Text: strings.Repeat("x", 400), ToolCalls: []llm.ToolCall{call("1", "recon", nil)}})
	require.NoError(t, e.agent(p, config.Budgets{MaxTokens: 120}).Run(context.Background()))
	assert.Len(t, p.Calls, 1)
}

func TestRun_UnknownToolReturnedAsErrorMessageNotCrash(t *testing.T) {
	e := setup(t, 20)
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("9", "rm_rf", nil)}},
		llm.Response{Text: "ok"},
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	require.Len(t, p.Calls, 2)
	last := p.Calls[1].Msgs[len(p.Calls[1].Msgs)-1]
	assert.Equal(t, "tool", last.Role)
	assert.Equal(t, "9", last.ToolCallID)
	assert.Contains(t, last.Text, "unknown tool")
}

func TestRun_RedactsEvidenceBeforeSendingToProvider(t *testing.T) {
	e := setup(t, 20)
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{compareCall(e)}},
		llm.Response{ToolCalls: []llm.ToolCall{recordCall(e)}},
		llm.Response{},
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))

	var toolMsgs []string
	for _, c := range p.Calls {
		for _, m := range c.Msgs {
			if m.Role == "tool" {
				toolMsgs = append(toolMsgs, m.Text)
			}
		}
	}
	require.NotEmpty(t, toolMsgs)
	joined := strings.Join(toolMsgs, "\n")
	assert.Contains(t, joined, "[REDACTED]")
	assert.NotContains(t, joined, rawToken)

	require.Len(t, e.store.List(), 1)
	raw, _ := json.Marshal(e.store.List()[0])
	assert.Contains(t, string(raw), rawToken)
}

func TestRun_RecordFindingDoesNotAttachUnrelatedOrModelEvidence(t *testing.T) {
	e := setup(t, 20)
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "http_request", map[string]string{"method": "GET", "url": e.srv.URL + "/other"})}},
		llm.Response{ToolCalls: []llm.ToolCall{call("2", "record_finding", map[string]any{
			"title": "X", "class": "bola", "severity": "high", "endpoint": e.srv.URL + "/target",
			"consequence": "c", "remediation": "r",
			"evidence": []finding.Evidence{{Note: "model-fabricated"}},
		})}},
		llm.Response{},
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	require.Len(t, e.store.List(), 1)
	assert.Empty(t, e.store.List()[0].Evidence)
}

type alwaysTool struct{ n int }

func (a *alwaysTool) Chat(ctx context.Context, _ []llm.Message, _ []llm.ToolDef) (llm.Response, error) {
	a.n++
	return llm.Response{ToolCalls: []llm.ToolCall{call("r", "recon", nil)}}, nil
}

func TestRun_IterationCapStopsRunawayLoop(t *testing.T) {
	e := setup(t, 20)
	p := &alwaysTool{}
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	assert.Equal(t, maxIterations, p.n)
}
