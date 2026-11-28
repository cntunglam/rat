package agent

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/lamcao/aipentest/internal/toolexec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rawToken     = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlc2ln"
	bodySecret   = "hunter2bodysecret"
	cookieSecret = "sess-secret-value-xyz"
)

type env struct {
	srv   *httptest.Server
	eng   *httpengine.Engine
	store *finding.Store
}

func setup(t *testing.T, maxReq int) env {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// A non-keyword cookie name (session) and a secret in the body: both
		// must be masked for the provider but kept raw in the store.
		w.Header().Set("Set-Cookie", "session="+cookieSecret+"; Path=/")
		_, _ = w.Write([]byte(`{"owner":"alice","note":"private order 1234","password":"` + bodySecret + `"}`))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	accts := []config.Account{{ID: "alice", Role: "user", BearerToken: rawToken}, {ID: "bob", Role: "user", BearerToken: "bobtoken"}}
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	return env{srv, httpengine.New(accts, pol, maxReq), finding.NewStore()}
}

func (e env) agent(p llm.Provider, b config.Budgets) *Agent {
	return New(p, e.eng, e.store, recon.Surface{}, []config.Account{{ID: "alice"}, {ID: "bob"}}, b, nil, nil, "", nil, NetworkOptions{})
}

func call(id, name string, args any) llm.ToolCall {
	b, _ := json.Marshal(args)
	return llm.ToolCall{ID: id, Name: name, Args: b}
}

func compareCall(e env) llm.ToolCall {
	return call("1", "compare_access", map[string]string{"owner_id": "alice", "other_id": "bob", "url": e.srv.URL + "/orders/1"})
}

func recordCall(e env) llm.ToolCall {
	// Class must match the native check's emitted class (compare_access ->
	// "broken-access-control") for the finding to be verified under the class gate.
	return call("2", "record_finding", finding.Finding{Title: "IDOR", Class: "broken-access-control", Severity: "high", Endpoint: e.srv.URL + "/orders/1", Consequence: "c", Remediation: "r"})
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
	// Backed by a successful native check (compare_access) => verified.
	assert.False(t, e.store.List()[0].Unverified)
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
	require.NoError(t, e.agent(p, config.Budgets{MaxTokens: 200}).Run(context.Background()))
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
	// Authorization bearer token, response-body secret, and Set-Cookie
	// credential must all be masked in what the provider received.
	assert.NotContains(t, joined, rawToken, "bearer token leaked to provider")
	assert.NotContains(t, joined, bodySecret, "response-body secret leaked to provider")
	assert.NotContains(t, joined, cookieSecret, "Set-Cookie credential leaked to provider")

	require.Len(t, e.store.List(), 1)
	raw, _ := json.Marshal(e.store.List()[0])
	// The stored copy stays RAW for reproduction.
	assert.Contains(t, string(raw), rawToken)
	assert.Contains(t, string(raw), bodySecret)
	assert.Contains(t, string(raw), cookieSecret)
}

// TestRun_ReconSecretValuesRedactedToProvider proves fix 2 for recon: frontend
// secret values must be masked for the provider while a.surface stays raw.
func TestRun_ReconSecretValuesRedactedToProvider(t *testing.T) {
	e := setup(t, 20)
	const awsKey = "AKIAABCDEFGHIJKLMNOP"
	surface := recon.Surface{
		Endpoints:       []string{"/api/x"},
		FrontendSecrets: []recon.SecretCandidate{{Value: awsKey, Kind: "aws_access_key", SourceURL: "http://t/app.js"}},
	}
	ag := New(nil, e.eng, e.store, surface, []config.Account{{ID: "alice"}, {ID: "bob"}}, config.Budgets{}, nil, nil, "", nil, NetworkOptions{})
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "recon", nil)}},
		llm.Response{},
	)
	ag.p = p
	require.NoError(t, ag.Run(context.Background()))

	var joined string
	for _, c := range p.Calls {
		for _, m := range c.Msgs {
			if m.Role == "tool" {
				joined += m.Text + "\n"
			}
		}
	}
	assert.NotContains(t, joined, awsKey, "recon secret value leaked to provider")
	assert.Contains(t, joined, "aws_access_key", "kind should still reach the model")
	// a.surface stays raw for the store/report.
	assert.Equal(t, awsKey, ag.surface.FrontendSecrets[0].Value)
}

func TestRun_ReportsOutcome(t *testing.T) {
	t.Run("completed", func(t *testing.T) {
		e := setup(t, 20)
		ag := e.agent(llm.NewFake(llm.Response{Text: "done"}), config.Budgets{})
		require.NoError(t, ag.Run(context.Background()))
		assert.Equal(t, OutcomeCompleted, ag.Outcome())
	})
	t.Run("request budget", func(t *testing.T) {
		e := setup(t, 1) // compare_access needs 2 requests
		ag := e.agent(llm.NewFake(llm.Response{ToolCalls: []llm.ToolCall{compareCall(e)}}), config.Budgets{})
		require.NoError(t, ag.Run(context.Background()))
		assert.Equal(t, OutcomeRequestBudget, ag.Outcome())
	})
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
	// No matching native evidence => stored but flagged unverified, not dropped.
	assert.True(t, e.store.List()[0].Unverified)
}

// TestRun_ErroredHTTPRequestDoesNotBecomeFindingEvidence proves fix 1(a): an
// http_request that errors (here a 401 -> ErrAuthFailed, whose evidence IS
// returned by the engine) must not be retained as lastEvidence, so a later
// record_finding on that endpoint gets no evidence and is flagged unverified.
func TestRun_ErroredHTTPRequestDoesNotBecomeFindingEvidence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	accts := []config.Account{{ID: "alice", Role: "user", BearerToken: rawToken}, {ID: "bob", Role: "user", BearerToken: "bobtoken"}}
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	ag := New(nil, httpengine.New(accts, pol, 20), store, recon.Surface{}, []config.Account{{ID: "alice"}, {ID: "bob"}}, config.Budgets{}, nil, nil, "", nil, NetworkOptions{})

	res := srv.URL + "/secret"
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "http_request", map[string]string{"account_id": "alice", "method": "GET", "url": res})}},
		llm.Response{ToolCalls: []llm.ToolCall{call("2", "record_finding", finding.Finding{Title: "leak", Class: "info", Severity: "high", Endpoint: res, Consequence: "c", Remediation: "r"})}},
		llm.Response{},
	)
	ag.p = p
	require.NoError(t, ag.Run(context.Background()))
	require.Len(t, store.List(), 1)
	assert.Empty(t, store.List()[0].Evidence, "401 capture must not back the finding")
	assert.True(t, store.List()[0].Unverified)
}

type alwaysTool struct{ n int }

func (a *alwaysTool) Chat(ctx context.Context, _ []llm.Message, _ []llm.ToolDef) (llm.Response, error) {
	a.n++
	// Vary args each turn so stall detection (identical-call streak) is not tripped.
	return llm.Response{ToolCalls: []llm.ToolCall{call("r", "recon", map[string]int{"n": a.n})}}, nil
}

func TestRun_IterationCapStopsRunawayLoop(t *testing.T) {
	e := setup(t, 20)
	p := &alwaysTool{}
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	assert.Equal(t, maxIterations, p.n)
}

func TestRun_MaxTokensTurnIsNotCompleted(t *testing.T) {
	e := setup(t, 20)
	ag := e.agent(llm.NewFake(llm.Response{Text: "cut", StopReason: llm.StopMaxTokens}), config.Budgets{})
	require.NoError(t, ag.Run(context.Background()))
	assert.Equal(t, OutcomeTruncated, ag.Outcome())
	assert.NotEqual(t, OutcomeCompleted, ag.Outcome())
}

func TestRun_RefusalTurnIsNotCompleted(t *testing.T) {
	e := setup(t, 20)
	ag := e.agent(llm.NewFake(llm.Response{Text: "no", StopReason: llm.StopRefusal}), config.Budgets{})
	require.NoError(t, ag.Run(context.Background()))
	assert.Equal(t, OutcomeRefused, ag.Outcome())
}

type limitProvider struct{ inner *llm.FakeProvider }

func (l *limitProvider) Chat(ctx context.Context, m []llm.Message, t []llm.ToolDef) (llm.Response, error) {
	r, err := l.inner.Chat(ctx, m, t)
	if err != nil {
		return llm.Response{}, llm.ErrProviderLimit
	}
	return r, nil
}

func TestRun_ProviderLimitErrorIsCleanOutcome(t *testing.T) {
	e := setup(t, 20)
	p := &limitProvider{llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{compareCall(e)}},
		llm.Response{ToolCalls: []llm.ToolCall{recordCall(e)}},
	)}
	ag := e.agent(p, config.Budgets{})
	require.NoError(t, ag.Run(context.Background()))
	assert.Equal(t, OutcomeProviderLimit, ag.Outcome())
	assert.Len(t, e.store.List(), 1)
}

// errProvider always returns a plain (non-ErrProviderLimit) error, modelling a
// genuine transport/API failure.
type errProvider struct{}

func (errProvider) Chat(context.Context, []llm.Message, []llm.ToolDef) (llm.Response, error) {
	return llm.Response{}, errors.New("boom: upstream failed")
}

// TestRun_ProviderErrorIsNotCompleted proves I1: a genuine provider error ends
// the run with a non-nil error AND the OutcomeProviderError outcome, never the
// default OutcomeCompleted that would read as "model finished".
func TestRun_ProviderErrorIsNotCompleted(t *testing.T) {
	e := setup(t, 20)
	ag := e.agent(errProvider{}, config.Budgets{})
	err := ag.Run(context.Background())
	require.Error(t, err)
	assert.Equal(t, OutcomeProviderError, ag.Outcome())
	assert.NotEqual(t, OutcomeCompleted, ag.Outcome())
}

func TestRun_AccumulatesRealUsageAgainstMaxTokens(t *testing.T) {
	e := setup(t, 20)
	// Tiny text (chars/4 would be ~1) but large reported usage must trip the budget.
	p := llm.NewFake(
		llm.Response{Text: "a", ToolCalls: []llm.ToolCall{call("1", "recon", nil)}, Usage: llm.Usage{InputTokens: 300, OutputTokens: 100}},
		llm.Response{Text: "b", ToolCalls: []llm.ToolCall{call("2", "recon", nil)}, Usage: llm.Usage{InputTokens: 300, OutputTokens: 100}},
		llm.Response{Text: "c"},
	)
	ag := e.agent(p, config.Budgets{MaxTokens: 800})
	require.NoError(t, ag.Run(context.Background()))
	assert.Equal(t, OutcomeTokenBudget, ag.Outcome())
	assert.Len(t, p.Calls, 2)
}

func TestRun_AppendsAssistantToolCallsAndNativeToHistory(t *testing.T) {
	e := setup(t, 20)
	native := map[string]string{"raw": "turn"}
	tc := call("1", "recon", nil)
	p := llm.NewFake(
		llm.Response{Text: "using tool", ToolCalls: []llm.ToolCall{tc}, Native: native},
		llm.Response{},
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	require.Len(t, p.Calls, 2)
	var asst *llm.Message
	for i, m := range p.Calls[1].Msgs {
		if m.Role == "assistant" {
			asst = &p.Calls[1].Msgs[i]
		}
	}
	require.NotNil(t, asst)
	require.Len(t, asst.ToolCalls, 1)
	assert.Equal(t, "recon", asst.ToolCalls[0].Name)
	assert.Equal(t, native, asst.Native)
}

func TestRun_ScriptedSQLiThenRecordProducesVerifiedFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Count(id, "'")%2 == 1 {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual near '''"))
			return
		}
		_, _ = w.Write([]byte("item " + id))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	e := env{srv, httpengine.New(nil, pol, 20), finding.NewStore()}
	target := srv.URL + "/item?id=1"
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "test_sqli", map[string]string{"url": target, "param": "id"})}},
		llm.Response{ToolCalls: []llm.ToolCall{call("2", "record_finding", finding.Finding{Title: "SQLi", Class: "sql-injection", Severity: "high", Endpoint: target, Consequence: "c", Remediation: "r"})}},
		llm.Response{Text: "done"},
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	require.Len(t, e.store.List(), 1)
	f := e.store.List()[0]
	assert.Equal(t, "sql-injection", f.Class)
	assert.False(t, f.Unverified)
	assert.NotEmpty(t, f.Evidence)
}

func TestRun_SQLiUnknownArgsDoesNotCrash(t *testing.T) {
	e := setup(t, 20)
	bad := llm.ToolCall{ID: "7", Name: "test_sqli", Args: []byte(`{"url":`)}
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{bad}},
		llm.Response{Text: "ok"},
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	require.Len(t, p.Calls, 2)
	last := p.Calls[1].Msgs[len(p.Calls[1].Msgs)-1]
	assert.Equal(t, "tool", last.Role)
	assert.Equal(t, "7", last.ToolCallID)
	assert.Contains(t, last.Text, "invalid args")
}

func TestRun_ScriptedXSSThenRecordProducesVerifiedFinding(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>You searched for " + r.URL.Query().Get("q") + "</body></html>"))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	e := env{srv, httpengine.New(nil, pol, 20), finding.NewStore()}
	target := srv.URL + "/search?q=x"
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "test_reflected_xss", map[string]string{"url": target, "param": "q"})}},
		llm.Response{ToolCalls: []llm.ToolCall{call("2", "record_finding", finding.Finding{Title: "XSS", Class: "reflected-xss", Severity: "medium", Endpoint: target, Consequence: "c", Remediation: "r"})}},
		llm.Response{Text: "done"},
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	require.Len(t, e.store.List(), 1)
	f := e.store.List()[0]
	assert.Equal(t, "reflected-xss", f.Class)
	assert.False(t, f.Unverified)
	assert.NotEmpty(t, f.Evidence)
}

func TestRun_XSSMalformedArgsDoesNotCrash(t *testing.T) {
	e := setup(t, 20)
	bad := llm.ToolCall{ID: "8", Name: "test_reflected_xss", Args: []byte(`{"url":`)}
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{bad}},
		llm.Response{Text: "ok"},
	)
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	require.Len(t, p.Calls, 2)
	last := p.Calls[1].Msgs[len(p.Calls[1].Msgs)-1]
	assert.Equal(t, "tool", last.Role)
	assert.Equal(t, "8", last.ToolCallID)
	assert.Contains(t, last.Text, "invalid args")
}

func scanSurfaceAgent(t *testing.T, e env, cands ...recon.SecretCandidate) (*Agent, *llm.FakeProvider) {
	ag := New(nil, e.eng, e.store, recon.Surface{FrontendSecrets: cands}, []config.Account{{ID: "alice"}, {ID: "bob"}}, config.Budgets{}, nil, nil, "", nil, NetworkOptions{})
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "scan_frontend_secrets", nil)}},
		llm.Response{},
	)
	ag.p = p
	return ag, p
}

func TestRun_ScanFrontendSecretsRecordsSensitiveAsVerified(t *testing.T) {
	e := setup(t, 20)
	ag, _ := scanSurfaceAgent(t, e, recon.SecretCandidate{Value: "sk_live_SECRETVALUE1234567890", Kind: "stripe_secret_key", SourceURL: "http://t/app.js"})
	require.NoError(t, ag.Run(context.Background()))
	fs := e.store.List()
	require.Len(t, fs, 1)
	assert.Equal(t, "exposed-secret", fs[0].Class)
	assert.False(t, fs[0].Unverified)
	assert.True(t, strings.HasPrefix(fs[0].Endpoint, "http://t/app.js#"))
	b, _ := json.Marshal(fs[0].Evidence)
	assert.Contains(t, string(b), "sk_live_SECRETVALUE1234567890")
}

func TestRun_ScanFrontendSecretsMasksValuesToProvider(t *testing.T) {
	e := setup(t, 20)
	ag, p := scanSurfaceAgent(t, e,
		recon.SecretCandidate{Value: "sk_live_SECRETVALUE", Kind: "stripe_secret_key", SourceURL: "http://t/app.js"},
		recon.SecretCandidate{Value: "AMBIGUOUSSECRETVALUE9", Kind: "generic_token", SourceURL: "http://t/b.js"})
	require.NoError(t, ag.Run(context.Background()))
	var joined string
	for _, c := range p.Calls {
		for _, m := range c.Msgs {
			if m.Role == "tool" {
				joined += m.Text + "\n"
			}
		}
	}
	assert.NotContains(t, joined, "SECRETVALUE")
	require.NotEmpty(t, e.store.List())
	b, _ := json.Marshal(e.store.List()[0].Evidence)
	assert.Contains(t, string(b), "SECRETVALUE")
}

func TestRun_ScanFrontendSecretsEmptySurfaceNoCrash(t *testing.T) {
	e := setup(t, 20)
	ag, _ := scanSurfaceAgent(t, e)
	require.NoError(t, ag.Run(context.Background()))
	assert.Empty(t, e.store.List())
}

func TestRun_ScanFrontendSecretsRecordsAllSameAssetSecrets(t *testing.T) {
	e := setup(t, 20)
	ag, p := scanSurfaceAgent(t, e,
		recon.SecretCandidate{Value: "AKIAIOSFODNN7EXAMPLE", Kind: "aws", SourceURL: "http://t/app.js"},
		recon.SecretCandidate{Value: "sk_live_SECRETVALUE1234567890", Kind: "stripe", SourceURL: "http://t/app.js"})
	require.NoError(t, ag.Run(context.Background()))
	assert.Len(t, e.store.List(), 2)
	assert.Contains(t, p.Calls[1].Msgs[len(p.Calls[1].Msgs)-1].Text, `"recorded":2`)
}

func TestRun_ScanFrontendSecretsStripsQueryFromProviderURL(t *testing.T) {
	e := setup(t, 20)
	ag, p := scanSurfaceAgent(t, e,
		recon.SecretCandidate{Value: "Zk3pQ9vL2xR8mT5wN7bY4cH1", Kind: "token", SourceURL: "http://t/b.js?tok=LEAKME#frag"})
	require.NoError(t, ag.Run(context.Background()))
	last := p.Calls[1].Msgs[len(p.Calls[1].Msgs)-1].Text
	assert.Contains(t, last, "http://t/b.js")
	assert.NotContains(t, last, "LEAKME")
	assert.NotContains(t, last, "frag")
}

func toolMessages(p *llm.FakeProvider) string {
	var joined string
	for _, c := range p.Calls {
		for _, m := range c.Msgs {
			if m.Role == "tool" {
				joined += m.Text + "\n"
			}
		}
	}
	return joined
}

func extAgent(e env, r toolexec.Runner, pol *policy.Engine, targets []string, repo string, calls ...string) (*Agent, *llm.FakeProvider) {
	var rs []llm.Response
	for i, c := range calls {
		rs = append(rs, llm.Response{ToolCalls: []llm.ToolCall{call(string(rune('1'+i)), c, nil)}})
	}
	rs = append(rs, llm.Response{Text: "done"})
	p := llm.NewFake(rs...)
	return New(p, e.eng, e.store, recon.Surface{}, nil, config.Budgets{}, pol, targets, repo, r, NetworkOptions{}), p
}

func TestRun_RunNucleiRecordsFindings(t *testing.T) {
	e := setup(t, 20)
	out := `{"template-id":"CVE-2021-1234","info":{"name":"Some CVE","severity":"high","classification":{"cve-id":["CVE-2021-1234"]}},"matched-at":"http://a.test/vuln"}` + "\n"
	r := &toolexec.FakeRunner{Avail: map[string]bool{"nuclei": true}, Stdout: map[string][]byte{"nuclei": []byte(out)}}
	pol := policy.New(config.Scope{InScope: []string{"a.test"}}, config.PolicyConfig{})
	ag, p := extAgent(e, r, pol, []string{"http://a.test"}, "", "run_nuclei")
	require.NoError(t, ag.Run(context.Background()))
	fs := e.store.List()
	require.Len(t, fs, 1)
	assert.Equal(t, "Some CVE", fs[0].Title)
	assert.False(t, fs[0].Unverified)
	msg := toolMessages(p)
	assert.Contains(t, msg, `"recorded":1`)
	assert.NotContains(t, msg, "template-id")
}

func TestRun_ScanSourceSecretsMasksValuesToProvider(t *testing.T) {
	e := setup(t, 20)
	gl := `[{"RuleID":"aws-access-token","Description":"AWS Access Token","File":"config/prod.env","StartLine":12,"Secret":"AKIAIOSFODNN7EXAMPLE"}]`
	r := &toolexec.FakeRunner{Avail: map[string]bool{"gitleaks": true}, Stdout: map[string][]byte{"gitleaks": []byte(gl)}}
	ag, p := extAgent(e, r, nil, nil, "/repo", "scan_source_secrets")
	require.NoError(t, ag.Run(context.Background()))
	require.Len(t, e.store.List(), 1)
	assert.False(t, e.store.List()[0].Unverified)
	b, _ := json.Marshal(e.store.List()[0].Evidence)
	assert.Contains(t, string(b), "AKIAIOSFODNN7EXAMPLE")
	msg := toolMessages(p)
	assert.NotContains(t, msg, "AKIAIOSFODNN7EXAMPLE")
	assert.Contains(t, msg, `"recorded":1`)
}

func TestRun_ExternalToolsSkipGracefullyWhenAbsent(t *testing.T) {
	e := setup(t, 20)
	r := &toolexec.FakeRunner{Avail: map[string]bool{}}
	pol := policy.New(config.Scope{InScope: []string{"a.test"}}, config.PolicyConfig{})
	ag, p := extAgent(e, r, pol, []string{"http://a.test"}, "", "run_nuclei", "scan_source_secrets")
	require.NoError(t, ag.Run(context.Background()))
	assert.Empty(t, e.store.List())
	last := p.Calls[len(p.Calls)-1].Msgs
	n := 0
	for _, m := range last {
		if m.Role == "tool" && strings.Contains(m.Text, `"skipped":true`) {
			n++
		}
	}
	assert.Equal(t, 2, n)
	assert.Equal(t, OutcomeCompleted, ag.Outcome())
}

// scriptProvider returns gen(turn) each turn and records the messages seen.
type scriptProvider struct {
	gen   func(n int) llm.Response
	n     int
	calls [][]llm.Message
}

func (s *scriptProvider) Chat(_ context.Context, msgs []llm.Message, _ []llm.ToolDef) (llm.Response, error) {
	s.n++
	s.calls = append(s.calls, append([]llm.Message(nil), msgs...))
	return s.gen(s.n), nil
}

func TestRun_StopsOnIdenticalCallFlail(t *testing.T) {
	e := setup(t, 20)
	p := &scriptProvider{gen: func(int) llm.Response {
		return llm.Response{ToolCalls: []llm.ToolCall{call("1", "compare_access", map[string]string{"owner_id": "alice", "other_id": "bob", "url": "http://out-of-scope.invalid/x"})}}
	}}
	ag := e.agent(p, config.Budgets{})
	require.NoError(t, ag.Run(context.Background()))
	assert.Equal(t, OutcomeStalled, ag.Outcome())
	assert.LessOrEqual(t, p.n, stallStopThreshold+2)
}

func TestRun_StopsOnUnproductiveErrorStreak(t *testing.T) {
	e := setup(t, 20)
	p := &scriptProvider{gen: func(n int) llm.Response {
		return llm.Response{ToolCalls: []llm.ToolCall{call("x", "bogus_tool", map[string]int{"n": n})}}
	}}
	ag := e.agent(p, config.Budgets{})
	require.NoError(t, ag.Run(context.Background()))
	assert.Equal(t, OutcomeStalled, ag.Outcome())
	assert.LessOrEqual(t, p.n, stallStopThreshold+2)
}

func TestRun_SteeringNudgeInjectedOnce(t *testing.T) {
	e := setup(t, 20)
	p := &scriptProvider{gen: func(n int) llm.Response {
		return llm.Response{ToolCalls: []llm.ToolCall{call("x", "bogus_tool", map[string]int{"n": n})}}
	}}
	require.NoError(t, e.agent(p, config.Budgets{}).Run(context.Background()))
	require.Greater(t, p.n, stallNudgeThreshold+1)
	count := 0
	for _, m := range p.calls[len(p.calls)-1] {
		if m.Role == "user" && m.Text == stallNudgeMessage {
			count++
		}
	}
	assert.Equal(t, 1, count)
	// Not yet present before the threshold.
	for _, m := range p.calls[stallNudgeThreshold-1] {
		assert.NotEqual(t, stallNudgeMessage, m.Text)
	}
}

func TestRun_VariedProductiveWorkNotStalled(t *testing.T) {
	e := setup(t, 50)
	resps := []llm.Response{}
	for i := 0; i < 12; i++ {
		resps = append(resps, llm.Response{ToolCalls: []llm.ToolCall{call("c", "http_request", map[string]string{"account_id": "alice", "method": "GET", "url": e.srv.URL + "/orders/" + string(rune('a'+i))})}})
	}
	resps = append(resps, llm.Response{ToolCalls: []llm.ToolCall{compareCall(e)}},
		llm.Response{ToolCalls: []llm.ToolCall{recordCall(e)}}, llm.Response{Text: "done"})
	ag := e.agent(llm.NewFake(resps...), config.Budgets{})
	require.NoError(t, ag.Run(context.Background()))
	assert.Equal(t, OutcomeCompleted, ag.Outcome())
	assert.Len(t, e.store.List(), 1)
}

// TestRawEvidenceFor_DifferentClassSameEndpointNotVerified proves the class
// gate: a native candidate verifies a record_finding only when BOTH Endpoint
// and Class match. A sql-injection candidate must not verify a reflected-xss
// finding at the same endpoint; a same-class candidate must.
func TestRawEvidenceFor_DifferentClassSameEndpointNotVerified(t *testing.T) {
	target := "http://app.test/item?id=1"
	ev := []finding.Evidence{{
		Request:  finding.CapturedRequest{Method: "GET", URL: target},
		Response: finding.CapturedResponse{Status: 500},
		Note:     "sql error signature",
	}}
	recordXSS := call("1", "record_finding", finding.Finding{
		Title: "XSS", Class: "reflected-xss", Severity: "medium",
		Endpoint: target, Consequence: "c", Remediation: "r",
	})

	// Different class, same endpoint: not verified.
	e := setup(t, 20)
	ag := e.agent(llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{recordXSS}},
		llm.Response{Text: "done"},
	), config.Budgets{})
	ag.candidates = []finding.Finding{{Class: "sql-injection", Endpoint: target, Evidence: ev}}
	require.NoError(t, ag.Run(context.Background()))
	require.Len(t, e.store.List(), 1)
	f := e.store.List()[0]
	assert.Equal(t, "reflected-xss", f.Class)
	assert.True(t, f.Unverified, "a different-class candidate must not verify the finding")

	// Same class, same endpoint: verified (positive contrast).
	e2 := setup(t, 20)
	ag2 := e2.agent(llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{recordXSS}},
		llm.Response{Text: "done"},
	), config.Budgets{})
	ag2.candidates = []finding.Finding{{Class: "reflected-xss", Endpoint: target, Evidence: ev}}
	require.NoError(t, ag2.Run(context.Background()))
	require.Len(t, e2.store.List(), 1)
	f2 := e2.store.List()[0]
	assert.False(t, f2.Unverified, "a same-class candidate must verify the finding")
	assert.NotEmpty(t, f2.Evidence)

	// Keep-scanning case: the newest candidate at the endpoint is the wrong
	// class; the gate must skip it and still find the older matching candidate
	// rather than stopping at the first endpoint match.
	e3 := setup(t, 20)
	ag3 := e3.agent(llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{recordXSS}},
		llm.Response{Text: "done"},
	), config.Budgets{})
	ag3.candidates = []finding.Finding{
		{Class: "reflected-xss", Endpoint: target, Evidence: ev},
		{Class: "sql-injection", Endpoint: target, Evidence: ev}, // newest, wrong class
	}
	require.NoError(t, ag3.Run(context.Background()))
	require.Len(t, e3.store.List(), 1)
	f3 := e3.store.List()[0]
	assert.False(t, f3.Unverified, "the gate must keep scanning past a wrong-class match to the matching candidate")
	assert.NotEmpty(t, f3.Evidence)

	// Synonym case: the native check emits "broken-access-control" but the model
	// records the equivalent "idor"; canonicalization must still verify it.
	e4 := setup(t, 20)
	ag4 := e4.agent(llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "record_finding", finding.Finding{
			Title: "IDOR", Class: "idor", Severity: "high",
			Endpoint: target, Consequence: "c", Remediation: "r",
		})}},
		llm.Response{Text: "done"},
	), config.Budgets{})
	ag4.candidates = []finding.Finding{{Class: "broken-access-control", Endpoint: target, Evidence: ev}}
	require.NoError(t, ag4.Run(context.Background()))
	require.Len(t, e4.store.List(), 1)
	f4 := e4.store.List()[0]
	assert.False(t, f4.Unverified, "a synonym class (idor) must canonicalize and verify against broken-access-control")
	assert.NotEmpty(t, f4.Evidence)
}

// TestRawEvidenceFor_MissingAuthenticationVerifies proves a native
// missing-authentication candidate verifies a finding the model records with
// the canonical class or a synonym, while a genuine class mismatch stays
// unverified.
func TestRawEvidenceFor_MissingAuthenticationVerifies(t *testing.T) {
	target := "http://app.test/admin/users"
	ev := []finding.Evidence{{
		Request:  finding.CapturedRequest{Method: "GET", URL: target},
		Response: finding.CapturedResponse{Status: 200},
		Note:     "served without credentials",
	}}
	run := func(class, candClass string) finding.Finding {
		e := setup(t, 20)
		ag := e.agent(llm.NewFake(
			llm.Response{ToolCalls: []llm.ToolCall{call("1", "record_finding", finding.Finding{
				Title: "Unauth", Class: class, Severity: "high",
				Endpoint: target, Consequence: "c", Remediation: "r",
			})}},
			llm.Response{Text: "done"},
		), config.Budgets{})
		ag.candidates = []finding.Finding{{Class: candClass, Endpoint: target, Evidence: ev}}
		require.NoError(t, ag.Run(context.Background()))
		require.Len(t, e.store.List(), 1)
		return e.store.List()[0]
	}
	for _, c := range []string{"missing-authentication", "unauthenticated-access", "missing_auth", "No Auth"} {
		assert.False(t, run(c, "missing-authentication").Unverified, "class %q must verify", c)
	}
	assert.True(t, run("reflected-xss", "missing-authentication").Unverified, "genuine mismatch must stay unverified")
	assert.True(t, run("broken-access-control", "missing-authentication").Unverified, "distinct classes must not cross-verify")
}

// TestRun_SurfaceSourceURLQueryStrippedToProvider proves redactSurface keeps a
// token in a surface URL query from reaching the provider: a secret candidate's
// SourceURL is stripped whole, while an endpoint's query VALUES are redacted but
// its param NAMES are kept so the model can still choose a param to probe. The
// agent's raw surface is left unmutated.
func TestRun_SurfaceSourceURLQueryStrippedToProvider(t *testing.T) {
	e := setup(t, 20)
	surface := recon.Surface{
		Endpoints:       []string{"https://app/api?id=1&session=LEAKTOKEN#frag"},
		FrontendSecrets: []recon.SecretCandidate{{Value: "someval", Kind: "token", SourceURL: "https://app/x?token=LEAKTOKEN"}},
	}
	ag := New(nil, e.eng, e.store, surface, []config.Account{{ID: "alice"}, {ID: "bob"}}, config.Budgets{}, nil, nil, "", nil, NetworkOptions{})
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "recon", nil)}},
		llm.Response{},
	)
	ag.p = p
	require.NoError(t, ag.Run(context.Background()))

	joined := toolMessages(p)
	assert.NotContains(t, joined, "LEAKTOKEN", "a token in a surface URL query must not reach the provider")
	assert.NotContains(t, joined, "frag", "the fragment must be dropped")
	// SourceURL is stripped whole: base URL immediately followed by a closing quote.
	assert.Contains(t, joined, `"SourceURL":"https://app/x"`, "secret SourceURL query must be stripped")
	// Endpoint param NAMES survive (value redacted) so the model can pick a param.
	assert.Contains(t, joined, "id=REDACTED", "endpoint param name must survive with value redacted")
	assert.Contains(t, joined, "session=REDACTED", "endpoint param name must survive with value redacted")
	// The agent's raw surface stays intact for the store/report.
	assert.Equal(t, "https://app/x?token=LEAKTOKEN", ag.surface.FrontendSecrets[0].SourceURL)
	assert.Equal(t, "https://app/api?id=1&session=LEAKTOKEN#frag", ag.surface.Endpoints[0])
}

func TestRedactEndpointURL_DropsUserinfo(t *testing.T) {
	got := redactEndpointURL("https://user:hunter2@host.test/x?id=1#frag")
	assert.NotContains(t, got, "hunter2")
	assert.NotContains(t, got, "user")
	assert.Contains(t, got, "id=REDACTED")
}
