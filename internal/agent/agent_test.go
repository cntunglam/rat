package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cntunglam/rat/internal/audit"
	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/checks"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/cntunglam/rat/internal/toolexec"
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
	return New(p, e.eng, e.store, recon.Surface{}, []config.Account{{ID: "alice"}, {ID: "bob"}}, b, nil, nil, "", nil, NetworkOptions{}, PhaseOptions{})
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
	// Backed by a successful native check (compare_access) => verified, and the
	// stored finding carries the NATIVE check's text, never the model's.
	assert.Equal(t, `Broken access control: "bob" can read "alice"'s resource`, e.store.List()[0].Title)
	assert.Equal(t, "high", e.store.List()[0].Severity)
	assert.NotEmpty(t, e.store.List()[0].Evidence)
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
	e.store.Add(context.Background(), finding.Finding{Title: "partial"})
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
	ag := New(nil, e.eng, e.store, surface, []config.Account{{ID: "alice"}, {ID: "bob"}}, config.Budgets{}, nil, nil, "", nil, NetworkOptions{}, PhaseOptions{})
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
	ag := New(nil, httpengine.New(accts, pol, 20), store, recon.Surface{}, []config.Account{{ID: "alice"}, {ID: "bob"}}, config.Budgets{}, nil, nil, "", nil, NetworkOptions{}, PhaseOptions{})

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
	ag := New(nil, e.eng, e.store, recon.Surface{FrontendSecrets: cands}, []config.Account{{ID: "alice"}, {ID: "bob"}}, config.Budgets{}, nil, nil, "", nil, NetworkOptions{}, PhaseOptions{})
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
	return New(p, e.eng, e.store, recon.Surface{}, nil, config.Budgets{}, pol, targets, repo, r, NetworkOptions{}, PhaseOptions{}), p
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
	ag := New(nil, e.eng, e.store, surface, []config.Account{{ID: "alice"}, {ID: "bob"}}, config.Budgets{}, nil, nil, "", nil, NetworkOptions{}, PhaseOptions{})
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

// -- Task 3: phase-scoped agent ------------------------------------------------

// sqliHitServer returns a server emulating a SQL-injectable endpoint (odd quote
// count -> SQL error) that counts every hit, so a test can prove a check did or
// did not run.
func sqliHitServer(t *testing.T, hits *int) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*hits++
		id := r.URL.Query().Get("id")
		if strings.Count(id, "'")%2 == 1 {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("You have an error in your SQL syntax; check the manual near '''"))
			return
		}
		_, _ = w.Write([]byte("item " + id))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func toolNameSet(defs []llm.ToolDef) map[string]bool {
	names := map[string]bool{}
	for _, d := range defs {
		names[d.Name] = true
	}
	return names
}

func TestDispatch_DiscoverModeHasNoIntrusiveTools(t *testing.T) {
	names := toolNameSet(toolDefsFor("discover"))
	assert.True(t, names["propose_action"], "discover must offer propose_action")
	for _, intrusive := range []string{"test_sqli", "compare_access", "test_unauthenticated_access", "test_reflected_xss"} {
		assert.False(t, names[intrusive], "discover must not offer %s", intrusive)
	}
	// Passive discovery scanners remain available.
	for _, passive := range []string{"recon", "http_request", "record_finding", "run_nuclei", "scan_ports"} {
		assert.True(t, names[passive], "discover should offer %s", passive)
	}
}

func TestRun_DiscoverProposesActions(t *testing.T) {
	e := setup(t, 20)
	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "propose_action", map[string]string{
			"class": "sql-injection", "target": "http://h/s", "param": "q", "rationale": "dynamic param",
		})}},
		llm.Response{Text: "done"},
	)
	ag := New(p, e.eng, e.store, recon.Surface{}, nil, config.Budgets{}, nil, nil, "", nil, NetworkOptions{}, PhaseOptions{Phase: "discover"})
	require.NoError(t, ag.Run(context.Background()))
	prop := ag.Proposed()
	require.Len(t, prop, 1)
	assert.Equal(t, plan.StatusProposed, prop[0].Status)
	assert.False(t, prop[0].Mutating, "a GET-class sql-injection proposal is non-mutating")
	assert.Equal(t, "sql-injection", prop[0].Class)
	assert.NotEmpty(t, prop[0].ID)
}

func TestDispatch_ExecuteRefusesUnapprovedTarget(t *testing.T) {
	hits := 0
	srv := sqliHitServer(t, &hits)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	item := plan.Item{Class: "sql-injection", Target: srv.URL + "/item", Param: "id", Status: plan.StatusApproved}
	ag := New(nil, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{item}})
	// Same in-scope host, DIFFERENT path: scope allows it, but no approved plan item covers it.
	out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/OTHER?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.Contains(t, out, "refused: no approved plan item")
	assert.Equal(t, 0, hits, "no check must run for an unapproved target")
	assert.Empty(t, ag.candidates, "no candidate must be recorded")
}

func TestDispatch_ExecuteRunsApprovedTargetPayloadFree(t *testing.T) {
	hits := 0
	srv := sqliHitServer(t, &hits)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	item := plan.Item{Class: "sql-injection", Target: srv.URL + "/item", Param: "id", Status: plan.StatusApproved}
	ag := New(nil, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{item}})
	// ANY payload value in the query is allowed: the gate matches on class+target+param, not the payload.
	out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=whatever", "param": "id"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Greater(t, hits, 0, "the approved check must actually run")
	require.Len(t, ag.candidates, 1, "the approved check must produce a candidate")
}

// test_ssti is hard-gated against an approved plan item. With no approved ssti
// item it is refused fail-closed: NO probe is sent and NO candidate/finding is
// recorded. The class is tool-derived ("ssti"), never a model argument.
func TestRunSSTI_RefusedWithoutApproval(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	// Execute phase with an EMPTY approved plan: nothing authorises an ssti check.
	ag := New(nil, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: nil})

	out, err := ag.dispatch(context.Background(), call("1", "test_ssti", map[string]string{"url": srv.URL + "/p?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Equal(t, 0, hits, "no probe may be sent on a refusal")
	assert.Empty(t, ag.candidates, "no candidate may be recorded without an approved item")
	assert.Empty(t, store.List(), "no finding may be recorded without an approved item")
}

// With an approved ssti plan item, the gate opens and the check runs against an
// evaluating server, producing a native candidate for the ssti class.
func TestRunSSTI_RunsWhenApproved(t *testing.T) {
	expr := regexp.MustCompile(`\$\{(\d+)\*(\d+)\}|\{\{(\d+)\*(\d+)\}\}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		if m := expr.FindStringSubmatch(name); m != nil {
			a := firstInt(m[1], m[3])
			b := firstInt(m[2], m[4])
			_, _ = fmt.Fprintf(w, "result %d", a*b)
			return
		}
		_, _ = fmt.Fprintf(w, "hello %s", name)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	item := plan.Item{Class: "ssti", Target: srv.URL + "/greet", Param: "name", Status: plan.StatusApproved}
	ag := New(nil, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{item}})

	out, err := ag.dispatch(context.Background(), call("1", "test_ssti", map[string]string{"url": srv.URL + "/greet?name=x", "param": "name"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	require.Len(t, ag.candidates, 1, "the approved ssti check must produce a candidate")
	assert.Equal(t, "ssti", ag.candidates[0].Class)
}

func firstInt(ss ...string) int {
	for _, s := range ss {
		if s != "" {
			n, _ := strconv.Atoi(s)
			return n
		}
	}
	return 0
}

// test_nosqli is hard-gated against an approved plan item. With no approved
// nosql-injection item it is refused fail-closed: NO probe is sent and NO
// candidate/finding is recorded. The class is tool-derived ("nosql-injection"),
// never a model argument.
func TestRunNoSQLi_RefusedWithoutApproval(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	// Execute phase with an EMPTY approved plan: nothing authorises a nosqli check.
	ag := New(nil, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: nil})

	out, err := ag.dispatch(context.Background(), call("1", "test_nosqli", map[string]string{"url": srv.URL + "/users?id=1", "param": "id"}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Equal(t, 0, hits, "no probe may be sent on a refusal")
	assert.Empty(t, ag.candidates, "no candidate may be recorded without an approved item")
	assert.Empty(t, store.List(), "no finding may be recorded without an approved item")
}

// test_open_redirect is hard-gated against an approved plan item. With no
// approved open-redirect item it is refused fail-closed: NO probe is sent and NO
// candidate/finding is recorded. The class is tool-derived ("open-redirect"),
// never a model argument.
func TestRunOpenRedirect_RefusedWithoutApproval(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		// An actual open redirect, so a leaked probe would produce a finding.
		w.Header().Set("Location", r.URL.Query().Get("url"))
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	// Execute phase with an EMPTY approved plan: nothing authorises the check.
	ag := New(nil, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: nil})

	out, err := ag.dispatch(context.Background(), call("1", "test_open_redirect", map[string]string{"url": srv.URL + "/go?url=x", "param": "url"}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Equal(t, 0, hits, "no probe may be sent on a refusal")
	assert.Empty(t, ag.candidates, "no candidate may be recorded without an approved item")
	assert.Empty(t, store.List(), "no finding may be recorded without an approved item")
}

// With an approved open-redirect plan item, the gate opens and the check runs
// against a reflecting redirector, producing a native candidate for the class.
func TestRunOpenRedirect_RunsWhenApproved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", r.URL.Query().Get("url"))
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	item := plan.Item{Class: "open-redirect", Target: srv.URL + "/go", Param: "url", Status: plan.StatusApproved}
	ag := New(nil, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{item}})

	out, err := ag.dispatch(context.Background(), call("1", "test_open_redirect", map[string]string{"url": srv.URL + "/go?url=x", "param": "url"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	require.Len(t, ag.candidates, 1, "the approved open-redirect check must produce a candidate")
	assert.Equal(t, "open-redirect", ag.candidates[0].Class)
}

func TestRunCRLF_RefusedWithoutApproval(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		// An actual response-splitting sink, so a leaked probe would produce a
		// finding: split the decoded param on CRLF and set the trailing line as a
		// response header.
		for _, line := range strings.Split(r.URL.Query().Get("lang"), "\r\n")[1:] {
			if name, val, ok := strings.Cut(line, ": "); ok {
				w.Header().Set(name, val)
			}
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	// Execute phase with an EMPTY approved plan: nothing authorises the check.
	ag := New(nil, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: nil})

	out, err := ag.dispatch(context.Background(), call("1", "test_crlf", map[string]string{"url": srv.URL + "/page?lang=en", "param": "lang"}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Equal(t, 0, hits, "no probe may be sent on a refusal")
	assert.Empty(t, ag.candidates, "no candidate may be recorded without an approved item")
	assert.Empty(t, store.List(), "no finding may be recorded without an approved item")
}

// With an approved crlf plan item, the gate opens and the check runs against a
// response-splitting sink, producing a native candidate for the class.
func TestRunCRLF_RunsWhenApproved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, line := range strings.Split(r.URL.Query().Get("lang"), "\r\n")[1:] {
			if name, val, ok := strings.Cut(line, ": "); ok {
				w.Header().Set(name, val)
			}
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	store := finding.NewStore()
	item := plan.Item{Class: "crlf", Target: srv.URL + "/page", Param: "lang", Status: plan.StatusApproved}
	ag := New(nil, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{item}})

	out, err := ag.dispatch(context.Background(), call("1", "test_crlf", map[string]string{"url": srv.URL + "/page?lang=en", "param": "lang"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	require.Len(t, ag.candidates, 1, "the approved crlf check must produce a candidate")
	assert.Equal(t, "crlf", ag.candidates[0].Class)
}

func TestDispatch_ExecuteGateNegatives(t *testing.T) {
	hits := 0
	srv := sqliHitServer(t, &hits)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	newAgent := func(item plan.Item, phase string) *Agent {
		return New(nil, httpengine.New(nil, pol, 20), finding.NewStore(), recon.Surface{}, nil, config.Budgets{}, pol,
			[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: phase, Plan: []plan.Item{item}})
	}
	approved := plan.Item{Class: "sql-injection", Target: srv.URL + "/item", Param: "id", Status: plan.StatusApproved}

	t.Run("wrong param", func(t *testing.T) {
		hits = 0
		ag := newAgent(approved, "execute")
		out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?name=x", "param": "name"}))
		require.NoError(t, err)
		assert.Contains(t, out, "refused: no approved plan item")
		assert.Equal(t, 0, hits)
	})
	t.Run("different class tool on approved target", func(t *testing.T) {
		hits = 0
		ag := newAgent(approved, "execute")
		out, err := ag.dispatch(context.Background(), call("1", "test_reflected_xss", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
		require.NoError(t, err)
		assert.Contains(t, out, "refused: no approved plan item")
		assert.Equal(t, 0, hits)
	})
	for _, st := range []plan.Status{plan.StatusProposed, plan.StatusRejected, plan.StatusExecuted} {
		t.Run("status "+string(st)+" is not approved", func(t *testing.T) {
			hits = 0
			item := approved
			item.Status = st
			ag := newAgent(item, "execute")
			out, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
			require.NoError(t, err)
			assert.Contains(t, out, "refused: no approved plan item")
			assert.Equal(t, 0, hits)
		})
	}
	t.Run("intrusive tool rejected in discover phase", func(t *testing.T) {
		hits = 0
		ag := newAgent(approved, "discover")
		_, err := ag.dispatch(context.Background(), call("1", "test_sqli", map[string]string{"url": srv.URL + "/item?id=1", "param": "id"}))
		require.Error(t, err, "test_sqli must not be dispatchable in discover phase")
		assert.Equal(t, 0, hits)
	})
	t.Run("unknown phase refuses every tool", func(t *testing.T) {
		ag := newAgent(approved, "Execute") // not a recognized phase
		_, err := ag.dispatch(context.Background(), call("1", "recon", nil))
		require.Error(t, err, "an unknown phase must expose no tools")
	})
}

func TestRun_SeedsTokensAndTranscript(t *testing.T) {
	e := setup(t, 20)
	seed := []llm.Message{{Role: "system", Text: "seeded system prompt"}, {Role: "user", Text: "prior phase context"}}
	p := llm.NewFake(llm.Response{Text: "done"})
	ag := New(p, e.eng, e.store, recon.Surface{}, nil, config.Budgets{}, nil, nil, "", nil, NetworkOptions{},
		PhaseOptions{SeedTokens: 1000, SeedTranscript: seed})
	require.NoError(t, ag.Run(context.Background()))
	assert.GreaterOrEqual(t, ag.TokensUsed(), 1000, "token count must be seeded by SeedTokens")
	tr := ag.Transcript()
	require.NotEmpty(t, tr)
	assert.Equal(t, "seeded system prompt", tr[0].Text, "the seeded transcript must lead the message list")
}

func TestNew_LegacyPhaseEmptyUnchanged(t *testing.T) {
	legacy := toolDefsFor("")
	full := toolDefs()
	require.Len(t, legacy, len(full), "legacy phase must expose exactly the current full tool set")
	names := toolNameSet(legacy)
	for _, d := range full {
		assert.True(t, names[d.Name], "legacy must include %s", d.Name)
	}
	assert.False(t, names["propose_action"], "legacy must not expose propose_action")
}

// Fix 1: the discover system prompt must steer the model to propose_action and
// must not name the intrusive check tools (which discover does not offer); the
// execute prompt is the inverse; legacy is unchanged.
func TestSystemPromptFor_PhaseAware(t *testing.T) {
	d := systemPromptFor("discover")
	assert.Contains(t, d, "propose_action", "discover prompt must mention propose_action")
	assert.NotContains(t, d, "test_sqli", "discover prompt must not name the intrusive check tools")
	assert.NotContains(t, d, "compare_access")

	ex := systemPromptFor("execute")
	assert.Contains(t, ex, "test_sqli", "execute prompt must name the intrusive check tools")
	assert.NotContains(t, ex, "propose_action", "execute prompt must not mention propose_action")

	assert.Equal(t, systemPrompt, systemPromptFor(""), "legacy prompt must be unchanged")
	assert.Equal(t, systemPrompt, systemPromptFor("weird"), "unknown phase falls back to the legacy prompt")
}

// Fix 2: a model that keeps asking for an unapproved (gate-refused) target with
// a VARIED target each turn must still be stopped by the stall detector, even
// though no two calls are identical and no error is returned.
func TestRun_ExecuteGateRefusalStallsRun(t *testing.T) {
	e := setup(t, 100)
	p := &scriptProvider{gen: func(n int) llm.Response {
		// Vary the target each turn so the identical-call streak never trips; only
		// the unproductive (refusal) streak can bound this run.
		return llm.Response{ToolCalls: []llm.ToolCall{call("x", "test_sqli", map[string]string{
			"url": fmt.Sprintf("http://h/p%d?id=1", n), "param": "id",
		})}}
	}}
	// Execute phase with an empty approved plan: every intrusive call is refused.
	ag := New(p, e.eng, e.store, recon.Surface{}, nil, config.Budgets{}, nil, nil, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute"})
	require.NoError(t, ag.Run(context.Background()))
	assert.Equal(t, OutcomeStalled, ag.Outcome())
	assert.LessOrEqual(t, p.n, stallStopThreshold+2, "the gate-refusal streak must trip the stall stop, not run to the iteration cap")
}

// Fix 3: a run that stops mid tool-batch (here a budget hit on the second of two
// tool calls in one assistant turn) must not leave dangling assistant tool_calls
// in Transcript(); the incomplete trailing turn is trimmed.
func TestTranscript_TrimsDanglingToolCallsOnMidBatchStop(t *testing.T) {
	e := setup(t, 1) // recon uses 0 requests; compare_access needs 2, so its 2nd trips the budget
	recon := call("1", "recon", nil)
	cmp := call("2", "compare_access", map[string]string{"owner_id": "alice", "other_id": "bob", "url": e.srv.URL + "/orders/1"})
	p := llm.NewFake(llm.Response{ToolCalls: []llm.ToolCall{recon, cmp}})
	ag := e.agent(p, config.Budgets{})
	require.NoError(t, ag.Run(context.Background()))
	require.Equal(t, OutcomeRequestBudget, ag.Outcome())

	tr := ag.Transcript()
	answered := map[string]bool{}
	for _, m := range tr {
		if m.Role == "tool" {
			answered[m.ToolCallID] = true
		}
	}
	for _, m := range tr {
		if m.Role == "assistant" {
			for _, tc := range m.ToolCalls {
				assert.True(t, answered[tc.ID], "transcript left a dangling tool call %q with no result", tc.ID)
			}
		}
	}

	// Positive contrast: a fully-answered batch is retained, not over-trimmed.
	e2 := setup(t, 20)
	p2 := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "recon", nil)}},
		llm.Response{Text: "done"},
	)
	ag2 := e2.agent(p2, config.Budgets{})
	require.NoError(t, ag2.Run(context.Background()))
	tr2 := ag2.Transcript()
	var sawAssistantTool, sawToolResult bool
	for _, m := range tr2 {
		if m.Role == "assistant" && len(m.ToolCalls) > 0 {
			sawAssistantTool = true
		}
		if m.Role == "tool" && m.ToolCallID == "1" {
			sawToolResult = true
		}
	}
	assert.True(t, sawAssistantTool, "a complete tool turn must be kept")
	assert.True(t, sawToolResult, "the answered tool result must be kept")
}

// Fix 1: http_request is phase-gated independently of policy config. A mutating
// (non-idempotent) raw request is refused in discover unconditionally and in
// execute without an approved mutating plan item, and no request is made on a
// refusal; an idempotent GET is always allowed.
func TestDispatch_HTTPRequestMutationGate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	newAgent := func(phase string, items ...plan.Item) *Agent {
		return New(nil, httpengine.New(nil, pol, 20), finding.NewStore(), recon.Surface{}, nil, config.Budgets{}, pol,
			[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: phase, Plan: items, AllowDestructive: true})
	}
	post := func(target string) llm.ToolCall {
		return call("1", "http_request", map[string]string{"method": "POST", "url": target, "body": "x"})
	}
	target := srv.URL + "/thing"

	t.Run("discover refuses a mutating method and makes no request", func(t *testing.T) {
		ag := newAgent("discover")
		out, err := ag.dispatch(context.Background(), post(target))
		require.NoError(t, err)
		assert.Contains(t, out, httpGateRefusalPrefix)
		assert.Zero(t, ag.eng.RequestsUsed(), "no request budget may be spent on refusal")
	})

	t.Run("discover still allows an idempotent GET", func(t *testing.T) {
		ag := newAgent("discover")
		out, err := ag.dispatch(context.Background(), call("1", "http_request", map[string]string{"method": "GET", "url": srv.URL + "/g"}))
		require.NoError(t, err)
		assert.NotContains(t, out, "refused")
		assert.Equal(t, 1, ag.eng.RequestsUsed(), "an idempotent request is sent")
	})

	t.Run("execute refuses a mutating method with only a non-mutating approved item", func(t *testing.T) {
		safe := plan.Item{Class: "sql-injection", Target: target, Mutating: false, Status: plan.StatusApproved}
		ag := newAgent("execute", safe)
		out, err := ag.dispatch(context.Background(), post(target))
		require.NoError(t, err)
		assert.Contains(t, out, httpGateRefusalPrefix)
		assert.Zero(t, ag.eng.RequestsUsed())
	})

	t.Run("execute refuses when the matching mutating item is only proposed", func(t *testing.T) {
		proposed := plan.Item{Class: "account-takeover", Target: target, Mutating: true, Status: plan.StatusProposed}
		ag := newAgent("execute", proposed)
		out, err := ag.dispatch(context.Background(), post(target))
		require.NoError(t, err)
		assert.Contains(t, out, httpGateRefusalPrefix)
		assert.Zero(t, ag.eng.RequestsUsed())
	})

	t.Run("execute allows a mutating method with an approved mutating item", func(t *testing.T) {
		approved := plan.Item{Class: "account-takeover", Target: target, Mutating: true, Status: plan.StatusApproved}
		ag := newAgent("execute", approved)
		out, err := ag.dispatch(context.Background(), post(target))
		require.NoError(t, err)
		assert.NotContains(t, out, "refused")
		assert.Equal(t, 1, ag.eng.RequestsUsed(), "the approved mutating request must actually be sent")
	})
}

// Task 7: a body/mutating injection (a non-GET method on an injection tool) is
// destructive-capable, so it is refused outright when allow_destructive is off —
// naming allow_destructive and spending no request budget — even though an
// approved mutating plan item covers it. With the switch on and the approved
// item, the probe runs.
func TestMutatingInjectionRefusedWhenSwitchOff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	target := srv.URL + "/search"
	approved := plan.Item{Class: "ssti", Target: target, Param: "q", Mutating: true, Status: plan.StatusApproved}
	newAgent := func(allow bool) *Agent {
		return New(nil, httpengine.New(nil, pol, 20), finding.NewStore(), recon.Surface{}, nil, config.Budgets{}, pol,
			[]string{srv.URL}, "", nil, NetworkOptions{},
			PhaseOptions{Phase: "execute", Plan: []plan.Item{approved}, AllowDestructive: allow})
	}
	bodyInject := call("1", "test_ssti", map[string]string{"url": target, "param": "q", "method": "POST", "field": "q"})

	t.Run("switch off refuses and makes no probe", func(t *testing.T) {
		ag := newAgent(false)
		out, err := ag.dispatch(context.Background(), bodyInject)
		require.NoError(t, err)
		assert.Contains(t, out, httpGateRefusalPrefix)
		assert.Contains(t, out, "allow_destructive", "the refusal must name the kill-switch")
		assert.Zero(t, ag.eng.RequestsUsed(), "no probe may be sent on refusal")
	})

	t.Run("switch on with an approved mutating item runs the probe", func(t *testing.T) {
		ag := newAgent(true)
		out, err := ag.dispatch(context.Background(), bodyInject)
		require.NoError(t, err)
		assert.NotContains(t, out, "refused")
		assert.Positive(t, ag.eng.RequestsUsed(), "the approved body injection must actually probe")
	})

	t.Run("switch on but no approved mutating item still refuses", func(t *testing.T) {
		ag := New(nil, httpengine.New(nil, pol, 20), finding.NewStore(), recon.Surface{}, nil, config.Budgets{}, pol,
			[]string{srv.URL}, "", nil, NetworkOptions{},
			PhaseOptions{Phase: "execute", Plan: nil, AllowDestructive: true})
		out, err := ag.dispatch(context.Background(), bodyInject)
		require.NoError(t, err)
		assert.Contains(t, out, httpGateRefusalPrefix)
		assert.Zero(t, ag.eng.RequestsUsed())
	})
}

// Task 7 (per-tool wiring): the mutating injectionGate is wired identically for
// test_nosqli and test_sqli as for test_ssti. A non-GET body probe is refused
// outright when allow_destructive is off — naming allow_destructive and spending
// no request budget — even with an approved mutating plan item; with the switch
// on and the approved item, the probe runs. This pins each tool to the gate so a
// future wiring regression on one tool is caught.
func TestMutatingInjectionPerToolGate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	target := srv.URL + "/session"

	cases := []struct {
		tool, class string
	}{
		{"test_nosqli", "nosql-injection"},
		{"test_sqli", "sql-injection"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.tool, func(t *testing.T) {
			approved := plan.Item{Class: c.class, Target: target, Param: "user", Mutating: true, Status: plan.StatusApproved}
			newAgent := func(allow bool) *Agent {
				// The budget must cover a full inconclusive SQLi probe (all read-class
				// families incl. the UNION ramp); the gate wiring is what this pins.
				return New(nil, httpengine.New(nil, pol, 100), finding.NewStore(), recon.Surface{}, nil, config.Budgets{}, pol,
					[]string{srv.URL}, "", nil, NetworkOptions{},
					PhaseOptions{Phase: "execute", Plan: []plan.Item{approved}, AllowDestructive: allow})
			}
			bodyInject := call("1", c.tool, map[string]string{"url": target, "param": "user", "method": "POST", "field": "user"})

			t.Run("switch off refuses and makes no probe", func(t *testing.T) {
				ag := newAgent(false)
				out, err := ag.dispatch(context.Background(), bodyInject)
				require.NoError(t, err)
				assert.Contains(t, out, httpGateRefusalPrefix)
				assert.Contains(t, out, "allow_destructive", "the refusal must name the kill-switch")
				assert.Zero(t, ag.eng.RequestsUsed(), "no probe may be sent on refusal")
			})

			t.Run("switch on with an approved mutating item runs the probe", func(t *testing.T) {
				ag := newAgent(true)
				out, err := ag.dispatch(context.Background(), bodyInject)
				require.NoError(t, err)
				assert.NotContains(t, out, "refused")
				assert.Positive(t, ag.eng.RequestsUsed(), "the approved body injection must actually probe")
			})
		})
	}
}

// gitConfigServer serves a realistic exposed /.git/config (200) and 404s
// everything else, for the native stack-check tests.
func gitConfigServer(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/config" {
			_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n\tbare = false\n"))
			return
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newStackAgent(t *testing.T, srv *httptest.Server, phase string, items []plan.Item) *Agent {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	return New(nil, httpengine.New(nil, pol, 20), finding.NewStore(), recon.Surface{}, nil,
		config.Budgets{}, pol, []string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: phase, Plan: items})
}

// A stack-check run against an approved plan item records a NATIVE-VERIFIED
// finding (Unverified==false), the same credibility status an external-tool
// finding earns — never a model-asserted GET.
func TestStackCheck_FindingIsNativeVerified(t *testing.T) {
	srv := gitConfigServer(t)
	item := plan.Item{Class: "exposed-vcs", Target: srv.URL, CheckID: "git-exposed", Status: plan.StatusApproved}
	ag := newStackAgent(t, srv, "execute", []plan.Item{item})

	out, err := ag.dispatch(context.Background(), call("1", "run_stack_check", map[string]string{"check_id": "git-exposed", "target": srv.URL}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")

	fs := ag.store.List()
	require.Len(t, fs, 1, "a hit must record exactly one finding")
	assert.False(t, fs[0].Unverified, "a stack-check finding must be native-verified (Unverified==false)")
	assert.Equal(t, "exposed-vcs", fs[0].Class)
	assert.NotEmpty(t, fs[0].Evidence, "the check's raw evidence must be attached")
}

// With no approved plan item (or one for a different CheckID), run_stack_check
// is refused fail-closed: no request is sent and no finding is recorded.
func TestStackCheck_RefusedWithoutApprovedItem(t *testing.T) {
	t.Run("no approved item at all", func(t *testing.T) {
		srv := gitConfigServer(t)
		ag := newStackAgent(t, srv, "execute", nil)
		out, err := ag.dispatch(context.Background(), call("1", "run_stack_check", map[string]string{"check_id": "git-exposed", "target": srv.URL}))
		require.NoError(t, err)
		assert.Contains(t, out, gateRefusalPrefix)
		assert.Empty(t, ag.store.List(), "no finding may be recorded without an approved item")
		assert.Zero(t, ag.eng.RequestsUsed(), "fail-closed: no request may be sent")
	})

	t.Run("approved item for a DIFFERENT CheckID does not gate this check open", func(t *testing.T) {
		srv := gitConfigServer(t)
		// Same class+target but a different CheckID must not authorise git-exposed.
		other := plan.Item{Class: "exposed-vcs", Target: srv.URL, CheckID: "env-exposed", Status: plan.StatusApproved}
		ag := newStackAgent(t, srv, "execute", []plan.Item{other})
		out, err := ag.dispatch(context.Background(), call("1", "run_stack_check", map[string]string{"check_id": "git-exposed", "target": srv.URL}))
		require.NoError(t, err)
		assert.Contains(t, out, gateRefusalPrefix)
		assert.Empty(t, ag.store.List())
		assert.Zero(t, ag.eng.RequestsUsed())
	})
}

// I1: in EXECUTE mode the model must be TOLD what was approved, or it can never
// supply the opaque check_id that run_stack_check requires and approved
// stack-check items stay inert. The approved plan (class/target/check_id) must
// appear in the initial messages sent to the provider, and a scripted run must
// then actually invoke run_stack_check and record the native-verified finding.
func TestExecute_SurfacesApprovedPlanToModel(t *testing.T) {
	srv := gitConfigServer(t)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	item := plan.Item{Class: "exposed-vcs", Target: srv.URL, CheckID: "git-exposed", Status: plan.StatusApproved}

	p := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{call("1", "run_stack_check", map[string]string{"check_id": "git-exposed", "target": srv.URL})}},
		llm.Response{StopReason: llm.StopEndTurn},
	)
	store := finding.NewStore()
	ag := New(p, httpengine.New(nil, pol, 20), store, recon.Surface{}, nil, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: []plan.Item{item}})

	require.NoError(t, ag.Run(context.Background()))

	// The model's initial messages must carry the approved check_id and target.
	require.NotEmpty(t, p.Calls)
	var seen string
	for _, m := range p.Calls[0].Msgs {
		seen += m.Text + "\n"
	}
	assert.Contains(t, seen, "check_id=git-exposed", "the approved check_id must be surfaced to the model")
	assert.Contains(t, seen, srv.URL, "the approved target must be surfaced to the model")

	// The scripted run then actually invoked the check and recorded a
	// native-verified finding — the end-to-end effect of Consumer 2.
	fs := store.List()
	require.Len(t, fs, 1, "the approved stack check must record exactly one finding")
	assert.False(t, fs[0].Unverified, "a stack-check finding must be native-verified")
	assert.Equal(t, "exposed-vcs", fs[0].Class)
}

// I1: a nil/empty approved plan adds NO plan message — the execute agent's
// initial messages stay exactly system + accounts.
func TestExecute_NoPlanMessageWhenPlanEmpty(t *testing.T) {
	p := llm.NewFake(llm.Response{StopReason: llm.StopEndTurn})
	ag := New(p, nil, finding.NewStore(), recon.Surface{}, []config.Account{{ID: "alice"}}, config.Budgets{},
		nil, nil, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute"})
	require.NoError(t, ag.Run(context.Background()))

	require.NotEmpty(t, p.Calls)
	msgs := p.Calls[0].Msgs
	assert.Len(t, msgs, 2, "nil plan: exactly system + accounts, no plan message")
	for _, m := range msgs {
		assert.NotContains(t, m.Text, "Approved plan")
	}
}

// I1: discover mode is unchanged — an approved plan set on a discover agent must
// NOT inject the execute-phase approved-plan message.
func TestDiscover_NoApprovedPlanMessage(t *testing.T) {
	p := llm.NewFake(llm.Response{StopReason: llm.StopEndTurn})
	item := plan.Item{Class: "exposed-vcs", Target: "https://h/", CheckID: "git-exposed", Status: plan.StatusApproved}
	ag := New(p, nil, finding.NewStore(), recon.Surface{}, []config.Account{{ID: "alice"}}, config.Budgets{},
		nil, nil, "", nil, NetworkOptions{}, PhaseOptions{Phase: "discover", Plan: []plan.Item{item}})
	require.NoError(t, ag.Run(context.Background()))

	require.NotEmpty(t, p.Calls)
	for _, m := range p.Calls[0].Msgs {
		assert.NotContains(t, m.Text, "Approved plan")
	}
}

// newDOMXSSAgent builds an execute-phase agent wired to a FakeBrowser, scoped to
// target's host, for the DOM-XSS execute-tool tests.
func newDOMXSSAgent(t *testing.T, target string, items []plan.Item, fb browserrecon.Browser) *Agent {
	t.Helper()
	u, _ := url.Parse(target)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	return New(nil, httpengine.New(nil, pol, 20), finding.NewStore(), recon.Surface{}, nil,
		config.Budgets{}, pol, []string{target}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: items, Browser: fb})
}

// run_dom_xss is hard-gated against an approved, PARAM-keyed plan item. With no
// approved item (or one for a different param), it is refused fail-closed: NO
// browser action is taken and NO finding is recorded. The class is the
// tool-derived "dom-xss" constant, never a model argument (the tool exposes no
// class arg), so the gate cannot be steered by the model.
func TestRunDOMXSS_RefusedWithoutApprovedItem(t *testing.T) {
	const target = "https://app.example.test/search"

	t.Run("no approved item at all", func(t *testing.T) {
		fb := browserrecon.NewFakeBrowser(nil)
		fb.DOMXSSSinks = map[string]bool{"q": true} // a sink exists, but no approval
		ag := newDOMXSSAgent(t, target, nil, fb)

		out, err := ag.dispatch(context.Background(), call("1", "run_dom_xss", map[string]string{"target": target, "param": "q"}))
		require.NoError(t, err)
		assert.Contains(t, out, gateRefusalPrefix)
		assert.Empty(t, fb.DOMXSSProbes, "fail-closed: no browser action may be taken on a refusal")
		assert.Empty(t, ag.store.List(), "no finding may be recorded without an approved item")
	})

	t.Run("approved item for a DIFFERENT param does not gate this param open", func(t *testing.T) {
		fb := browserrecon.NewFakeBrowser(nil)
		fb.DOMXSSSinks = map[string]bool{"q": true}
		// Same class+target but a different param must not authorise param q.
		other := plan.Item{Class: "dom-xss", Target: target, Param: "other", Status: plan.StatusApproved}
		ag := newDOMXSSAgent(t, target, []plan.Item{other}, fb)

		out, err := ag.dispatch(context.Background(), call("1", "run_dom_xss", map[string]string{"target": target, "param": "q"}))
		require.NoError(t, err)
		assert.Contains(t, out, gateRefusalPrefix)
		assert.Empty(t, fb.DOMXSSProbes, "fail-closed: no browser action for an unapproved param")
		assert.Empty(t, ag.store.List())
	})
}

// With an approved param-keyed dom-xss item, a confirmed sink execution records a
// NATIVE-VERIFIED finding (Unverified==false), active, with the browser
// observation attached as evidence — never a model-asserted claim.
func TestRunDOMXSS_FindingNativeVerified(t *testing.T) {
	const target = "https://app.example.test/search"
	fb := browserrecon.NewFakeBrowser(nil)
	fb.DOMXSSSinks = map[string]bool{"q": true}
	item := plan.Item{Class: "dom-xss", Target: target, Param: "q", Status: plan.StatusApproved}
	ag := newDOMXSSAgent(t, target, []plan.Item{item}, fb)

	out, err := ag.dispatch(context.Background(), call("1", "run_dom_xss", map[string]string{"target": target, "param": "q"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")

	require.Len(t, fb.DOMXSSProbes, 1, "an approved item must drive the browser exactly once")
	fs := ag.store.List()
	require.Len(t, fs, 1, "a confirmed DOM-XSS must record exactly one finding")
	assert.False(t, fs[0].Unverified, "a native-verified DOM-XSS finding must have Unverified==false")
	assert.Equal(t, "dom-xss", fs[0].Class, "the class is the tool-derived constant")
	assert.True(t, fs[0].Active, "an executed finding must be flagged active")
	assert.NotEmpty(t, fs[0].Evidence, "the browser observation must be attached as evidence")
}

// A stack-check plan item proposed for approval is non-mutating, so it is
// accepted by `approve --all-safe` and the default-safe model gate.
func TestStackCheck_ClassifiedNonMutating(t *testing.T) {
	item, ok := checks.ProposedItem("git-exposed", "http://h/")
	require.True(t, ok, "git-exposed must be a known stack check")
	assert.False(t, item.Mutating, "a proposed stack-check item must be non-mutating")
	assert.Equal(t, plan.StatusProposed, item.Status)
	assert.Equal(t, "git-exposed", item.CheckID)
	assert.Equal(t, "exposed-vcs", item.Class)
}

// fakeAuditSink records every audit event it receives, unredacted, for
// inspection. The real *audit.Log redacts on write; this fake does not, so
// tests that assert on redaction must use a real audit.Log instead.
type fakeAuditSink struct {
	mu sync.Mutex
	ev []audit.Event
}

func (f *fakeAuditSink) Log(e audit.Event) { f.mu.Lock(); defer f.mu.Unlock(); f.ev = append(f.ev, e) }

// TestDispatch_EmitsToolCallAndResult: a dispatched tool emits a tool_call then
// a tool_result on the same freshly-minted child span, whose ParentID is the
// phase span carried on ctx. Wiring the SAME sink into the engine proves the
// tool ran under the child span: its http event nests under the child, not the
// phase span.
func TestDispatch_EmitsToolCallAndResult(t *testing.T) {
	e := setup(t, 20)
	a := e.agent(llm.NewFake(), config.Budgets{})
	s := &fakeAuditSink{}
	a.SetAudit(s)
	e.eng.SetAudit(s) // same sink: the tool's http request must nest under the child span
	ctx := audit.WithSpan(context.Background(), audit.Span{ID: "phase1", Phase: "execute"})
	out, err := a.dispatch(ctx, call("1", "http_request", map[string]string{"method": "GET", "url": e.srv.URL + "/x"}))
	require.NoError(t, err)
	assert.NotEmpty(t, out)

	require.Len(t, s.ev, 3, "expected tool_call, http (engine), tool_result")
	tc, httpEv, tr := s.ev[0], s.ev[1], s.ev[2]
	assert.Equal(t, "tool_call", tc.Kind)
	assert.Equal(t, "http", httpEv.Kind)
	assert.Equal(t, "tool_result", tr.Kind)

	// A fresh child span, distinct from the phase span, shared by both agent events.
	assert.NotEmpty(t, tc.SpanID)
	assert.NotEqual(t, "phase1", tc.SpanID, "child span must be freshly minted, not the phase span")
	assert.Equal(t, tc.SpanID, tr.SpanID, "tool_call and tool_result share the child span")
	assert.Equal(t, "phase1", tc.ParentID, "child's parent is the phase span")
	assert.Equal(t, "phase1", tr.ParentID)
	assert.Equal(t, "execute", tc.Phase)
	assert.Equal(t, "execute", tr.Phase)
	assert.Equal(t, "ok", tr.Outcome)

	// The tool ran under the child span: its http event shares the child's span
	// ID, and its parent is the phase span (the engine logs sp.ID/sp.ParentID).
	assert.Equal(t, tc.SpanID, httpEv.SpanID, "the tool's http event runs on the child span")
	assert.Equal(t, "phase1", httpEv.ParentID, "the http event keeps the phase span as its parent")
}

// TestDispatch_ToolCallArgsAllowlisted: an http_request with a Bearer header, a
// ?token= query and a body yields a tool_call row carrying only the method and
// the redacted URL. Uses a real audit.Log (which redacts on write) and asserts
// over the persisted rows, so neither the token, the header nor the body leaks.
func TestDispatch_ToolCallArgsAllowlisted(t *testing.T) {
	e := setup(t, 20)
	a := e.agent(llm.NewFake(), config.Budgets{})
	path := filepath.Join(t.TempDir(), "audit.db")
	l, err := audit.Open(path)
	require.NoError(t, err)
	a.SetAudit(l)
	ctx := audit.WithSpan(context.Background(), audit.Span{ID: "p", Phase: "execute"})
	args := map[string]any{
		"method":  "GET",
		"url":     e.srv.URL + "/reset?token=SECRETTOKEN",
		"headers": map[string]string{"Authorization": "Bearer SECRETBEARER"},
		"body":    "SECRETBODY",
	}
	_, err = a.dispatch(ctx, call("1", "http_request", args))
	require.NoError(t, err)
	require.NoError(t, l.Close())

	evs, err := audit.Query(path, audit.Filter{})
	require.NoError(t, err)
	require.Len(t, evs, 2, "expected a tool_call and a tool_result row")
	var tc, tr audit.Event
	for _, ev := range evs {
		switch ev.Kind {
		case "tool_call":
			tc = ev
		case "tool_result":
			tr = ev
		}
	}
	// method + redacted URL only; no query, no detail.
	assert.Equal(t, "http_request GET "+e.srv.URL+"/reset", tc.Summary)
	assert.Empty(t, tc.Detail)

	// No secret survives into any persisted row (Target is redacted on write).
	for _, ev := range evs {
		row := fmt.Sprintf("%+v", ev)
		for _, bad := range []string{"SECRETTOKEN", "SECRETBEARER", "SECRETBODY", "Authorization", "Bearer", "token="} {
			assert.NotContainsf(t, row, bad, "%s row must not carry %q", ev.Kind, bad)
		}
	}
	// The result row carries no raw tool output (the server returns both secrets).
	trRow := fmt.Sprintf("%+v", tr)
	assert.NotContains(t, trRow, bodySecret)
	assert.NotContains(t, trRow, cookieSecret)
	assert.Equal(t, "ok", tr.Outcome)
}

// TestDispatch_NilAuditNoOp: with no sink on the agent, dispatch does not wrap
// the context, so a tool runs under the exact span it was handed. The engine's
// own sink proves it: its http event carries the untouched phase span "p".
func TestDispatch_NilAuditNoOp(t *testing.T) {
	e := setup(t, 20)
	a := e.agent(llm.NewFake(), config.Budgets{})
	// No a.SetAudit: the agent sink stays nil.
	s := &fakeAuditSink{}
	e.eng.SetAudit(s)
	ctx := audit.WithSpan(context.Background(), audit.Span{ID: "p", Phase: "execute"})
	out, err := a.dispatch(ctx, call("1", "http_request", map[string]string{"method": "GET", "url": e.srv.URL + "/x"}))
	require.NoError(t, err)
	assert.NotEmpty(t, out)

	require.Len(t, s.ev, 1, "a nil agent sink emits no agent events, only the engine's http event")
	assert.Equal(t, "http", s.ev[0].Kind)
	assert.Equal(t, "p", s.ev[0].SpanID, "dispatch did not wrap ctx: the tool ran on the handed span")
}

// TestToolCallAudit_AllowlistPerTool pins the per-tool allowlist on the pure
// toolCallAudit function: each tool fed headers, a body and a ?token= URL must
// produce a Summary/Detail that leak none of it, with the documented Detail
// shape, and an unlisted tool logs its name only.
func TestToolCallAudit_AllowlistPerTool(t *testing.T) {
	const secretURL = "https://h.example/path?token=SECRETTOKEN#frag"
	secretExtra := map[string]any{"headers": map[string]string{"Authorization": "Bearer SECRETBEARER"}, "body": "SECRETBODY"}
	with := func(m map[string]any) map[string]any {
		for k, v := range secretExtra {
			m[k] = v
		}
		return m
	}
	cases := []struct {
		name        string
		args        map[string]any
		wantSummary string
		wantDetail  string
	}{
		{"http_request", with(map[string]any{"method": "post", "url": secretURL}), "http_request POST https://h.example/path", ""},
		{"test_sqli", with(map[string]any{"url": secretURL, "param": "id"}), "test_sqli https://h.example/path", "param=id"},
		{"test_reflected_xss", with(map[string]any{"url": secretURL, "param": "q"}), "test_reflected_xss https://h.example/path", "param=q"},
		{"run_dom_xss", with(map[string]any{"target": secretURL, "param": "q"}), "run_dom_xss https://h.example/path", "param=q"},
		{"run_stack_check", with(map[string]any{"target": secretURL, "check_id": "git-exposed"}), "run_stack_check https://h.example/path", "check_id=git-exposed"},
		{"compare_access", with(map[string]any{"url": secretURL, "owner_id": "alice", "other_id": "bob"}), "compare_access https://h.example/path", "owner=alice other=bob"},
		{"test_unauthenticated_access", with(map[string]any{"url": secretURL}), "test_unauthenticated_access https://h.example/path", ""},
		{"record_finding", with(map[string]any{"title": "x"}), "record_finding", ""}, // unlisted: name only
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, summary, detail := toolCallAudit(call("1", c.name, c.args))
			assert.Equal(t, c.wantSummary, summary)
			assert.Equal(t, c.wantDetail, detail)
			// Summary and Detail are the model-visible, pre-redaction fields; they
			// must leak nothing. (Target intentionally carries the raw URL — the
			// sink redacts it on write — so it is not checked here.)
			for _, field := range []string{summary, detail} {
				for _, bad := range []string{"SECRETTOKEN", "SECRETBEARER", "SECRETBODY", "Authorization", "Bearer", "token="} {
					assert.NotContainsf(t, field, bad, "%s leaked %q", c.name, bad)
				}
			}
		})
	}
}

// TestDispatch_ResultOutcomes covers the refused and error tool_result outcomes
// (ok is covered by TestDispatch_EmitsToolCallAndResult): a discover-phase
// mutating http_request is refused, and an unknown tool errors.
func TestDispatch_ResultOutcomes(t *testing.T) {
	refusedAgent := func(e env) *Agent {
		return New(llm.NewFake(), e.eng, e.store, recon.Surface{}, nil, config.Budgets{}, nil, nil, "", nil, NetworkOptions{}, PhaseOptions{Phase: "discover"})
	}
	t.Run("refused", func(t *testing.T) {
		e := setup(t, 20)
		a := refusedAgent(e)
		s := &fakeAuditSink{}
		a.SetAudit(s)
		ctx := audit.WithSpan(context.Background(), audit.Span{ID: "p", Phase: "discover"})
		_, err := a.dispatch(ctx, call("1", "http_request", map[string]string{"method": "POST", "url": e.srv.URL + "/x"}))
		require.NoError(t, err) // a gate refusal returns a nil error
		require.Len(t, s.ev, 2)
		assert.Equal(t, "refused", s.ev[1].Outcome)
	})
	t.Run("error", func(t *testing.T) {
		e := setup(t, 20)
		a := e.agent(llm.NewFake(), config.Budgets{})
		s := &fakeAuditSink{}
		a.SetAudit(s)
		ctx := audit.WithSpan(context.Background(), audit.Span{ID: "p", Phase: "execute"})
		_, err := a.dispatch(ctx, call("1", "no_such_tool", map[string]string{}))
		require.Error(t, err)
		require.Len(t, s.ev, 2)
		assert.Equal(t, "error", s.ev[1].Outcome)
	})
}

func TestDestructiveRefusedWhenSwitchOff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	target := srv.URL + "/thing"
	approved := plan.Item{Class: "account-takeover", Target: target, Mutating: true, Status: plan.StatusApproved}
	mk := func(allow bool) *Agent {
		return New(nil, httpengine.New(nil, pol, 20), finding.NewStore(), recon.Surface{}, nil, config.Budgets{}, pol,
			[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{approved}, AllowDestructive: allow})
	}
	post := call("1", "http_request", map[string]string{"method": "POST", "url": target, "body": "x"})

	off := mk(false)
	out, err := off.dispatch(context.Background(), post)
	require.NoError(t, err)
	assert.Contains(t, out, httpGateRefusalPrefix)
	assert.Contains(t, out, "allow_destructive")
	assert.Zero(t, off.eng.RequestsUsed())

	on := mk(true)
	out, err = on.dispatch(context.Background(), post)
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Equal(t, 1, on.eng.RequestsUsed())
}

// --- test_jwt (A07 JWT-forgery tool, gated on allow_destructive) -------------

// makeTestJWT builds a JWT-shaped HS256 token (header.payload.sig) for the given
// payload. The signature segment is arbitrary: the oracle server below accepts a
// forged alg:none token or the exact real token by string identity, so it never
// needs to verify the HMAC. IsJWT accepts it (3 segments, header carries "alg").
func makeTestJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	hdr, err := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT"})
	require.NoError(t, err)
	pl, err := json.Marshal(payload)
	require.NoError(t, err)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(hdr) + "." + enc.EncodeToString(pl) + "." + enc.EncodeToString([]byte("sig"))
}

// jwtHeaderAlg returns the "alg" of a 3-segment token, or "" when it is not a
// decodable 3-segment JWT (so a 4-segment junk token reads as "").
func jwtHeaderAlg(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	s, _ := m["alg"].(string)
	return s
}

// jwtForgeryOracleServer accepts a forged alg:none token or the exact real token
// (string identity), and rejects everything else — an unauthenticated request, a
// junk token, and a tampered HS256 token whose signature it would reject. That
// is the minimum oracle CheckJWTForgery needs: authed is success-shaped and
// distinguishable from both the unauth and junk responses, and the alg:none
// forgery (tried first) is accepted.
func jwtForgeryOracleServer(t *testing.T, realToken string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := ""
		if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
			tok = strings.TrimPrefix(a, "Bearer ")
		}
		switch jwtHeaderAlg(tok) {
		case "none", "None", "NONE":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
			return
		}
		if tok == realToken {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("unauthorized"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// With allow_destructive OFF, test_jwt is refused BEFORE any probe even though an
// approved jwt-forgery item and a JWT account are present: the master switch
// dominates. The refusal names allow_destructive and spends zero requests.
func TestTestJWT_RefusedWhenSwitchOff(t *testing.T) {
	real := makeTestJWT(t, map[string]any{"sub": "alice", "role": "user"})
	srv := jwtForgeryOracleServer(t, real)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 20)
	store := finding.NewStore()
	item := plan.Item{Class: "jwt-forgery", Target: srv.URL + "/me", Status: plan.StatusApproved}
	ag := New(nil, eng, store, recon.Surface{}, []config.Account{{ID: "alice", BearerToken: real}}, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{item}, AllowDestructive: false})

	out, err := ag.dispatch(context.Background(), call("1", "test_jwt", map[string]string{"target": srv.URL + "/me"}))
	require.NoError(t, err)
	assert.Contains(t, out, jwtGateRefusalPrefix)
	assert.Contains(t, out, "allow_destructive")
	assert.Equal(t, 0, eng.RequestsUsed(), "a switch-off refusal must send no request")
	assert.Empty(t, ag.candidates, "no candidate may be recorded on refusal")
	assert.Empty(t, store.List(), "no finding may be recorded on refusal")
}

// With the switch ON and an approved jwt-forgery item, the gate opens and the
// check runs against an oracle that accepts an alg:none forgery, yielding a
// jwt-forgery finding. Requests are spent (probes were sent).
func TestTestJWT_RunsWhenApprovedAndSwitchOn(t *testing.T) {
	real := makeTestJWT(t, map[string]any{"sub": "alice", "role": "user"})
	srv := jwtForgeryOracleServer(t, real)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 20)
	store := finding.NewStore()
	item := plan.Item{Class: "jwt-forgery", Target: srv.URL + "/me", Status: plan.StatusApproved}
	ag := New(nil, eng, store, recon.Surface{}, []config.Account{{ID: "alice", BearerToken: real}}, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{item}, AllowDestructive: true})

	out, err := ag.dispatch(context.Background(), call("1", "test_jwt", map[string]string{"target": srv.URL + "/me"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Greater(t, eng.RequestsUsed(), 0, "the approved check must actually send probes")
	// test_jwt stores the finding DIRECTLY (not via a model-mediated candidate),
	// so the result is reported as "recorded" and the store holds the finding.
	require.Len(t, store.List(), 1, "the approved jwt-forgery check must record a finding directly")
	assert.Equal(t, "jwt-forgery", store.List()[0].Class)
	assert.Contains(t, out, "recorded")
	assert.Contains(t, out, "jwt-forgery")
}

// An account whose credential is opaque (not JWT-shaped) is a no-op: nothing can
// be forged from it, so test_jwt sends no probe, records nothing, and does not
// crash — even with the switch on and an approved item present.
func TestTestJWT_NonJWTTokenNoOp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no probe may be sent for a non-JWT credential")
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 20)
	store := finding.NewStore()
	item := plan.Item{Class: "jwt-forgery", Target: srv.URL + "/me", Status: plan.StatusApproved}
	ag := New(nil, eng, store, recon.Surface{}, []config.Account{{ID: "alice", BearerToken: "opaque-not-a-jwt"}}, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{item}, AllowDestructive: true})

	out, err := ag.dispatch(context.Background(), call("1", "test_jwt", map[string]string{"target": srv.URL + "/me"}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Equal(t, 0, eng.RequestsUsed(), "a non-JWT no-op must send no request")
	assert.Empty(t, ag.candidates)
	assert.Empty(t, store.List())
}

// The gate's class is the tool-derived "jwt-forgery" literal: a class/method
// field in the model's args can neither steer the gate nor borrow a different
// class's approval. Here only a broken-access-control item is approved, so a
// test_jwt call claiming class=broken-access-control is still refused for
// jwt-forgery, fail-closed with no probe.
func TestTestJWT_ClassIsToolDerived(t *testing.T) {
	real := makeTestJWT(t, map[string]any{"sub": "alice", "role": "user"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no probe may be sent when no jwt-forgery item is approved")
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 20)
	store := finding.NewStore()
	// Only a DIFFERENT class is approved for this target.
	item := plan.Item{Class: "broken-access-control", Target: srv.URL + "/me", Status: plan.StatusApproved}
	ag := New(nil, eng, store, recon.Surface{}, []config.Account{{ID: "alice", BearerToken: real}}, config.Budgets{}, pol,
		[]string{srv.URL}, "", nil, NetworkOptions{}, PhaseOptions{Phase: "execute", Plan: []plan.Item{item}, AllowDestructive: true})

	out, err := ag.dispatch(context.Background(), call("1", "test_jwt", map[string]string{
		"target": srv.URL + "/me", "class": "broken-access-control", "method": "GET",
	}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Contains(t, out, "jwt-forgery", "the gate must refuse for the tool-derived jwt-forgery class, not the model's class arg")
	assert.Equal(t, 0, eng.RequestsUsed(), "no probe may be sent on a gate refusal")
	assert.Empty(t, ag.candidates)
}

// --- test_session -----------------------------------------------------------

// sessionLoginPage returns a FakePage that serves a drivable login form whose
// post-login session (and pre-submit baseline) both carry session=FIXED, so the
// session identifier is NOT rotated on login (session fixation) and the authed
// cookie is available for the invalidation probe.
func sessionLoginPage() browserrecon.FakePage {
	authed := browserrecon.Session{Cookies: []*http.Cookie{{Name: "session", Value: "FIXED"}}}
	return browserrecon.FakePage{
		Form: []browserrecon.FormField{
			{Selector: "#u", Name: "username", Type: "text"},
			{Selector: "#pw", Type: "password"},
		},
		LoginSession:   authed,
		PreAuthSession: authed, // same session value before and after login -> fixation
	}
}

// newSessionAgent builds an execute-phase agent wired to a FakeBrowser and an
// httptest server that honours session=FIXED forever (so a captured session
// survives the engagement's logout -> invalidation finding) and is
// body-shape-distinct from the no-cookie response (a valid oracle). The account
// carries a BrowserLogin whose Logout path "/logout" the fake serves. It returns
// the agent, the protected target, and the fake browser.
func newSessionAgent(t *testing.T, items []plan.Item, withLogin bool) (*Agent, string, *browserrecon.FakeBrowser) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("session"); err == nil && c.Value == "FIXED" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TOP SECRET DASHBOARD DATA for the signed-in user"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("please log in"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})

	target := srv.URL + "/account"
	fb := browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{
		srv.URL + "/login":  sessionLoginPage(),
		target:              {}, // rendered first by Logout (carries the authed jar)
		srv.URL + "/logout": {}, // the logout navigation target
	})

	var login config.LoginSpec
	if withLogin {
		login = config.LoginSpec{URL: srv.URL + "/login", Username: "u", Password: "p", Logout: "/logout"}
	}
	ag := New(nil, httpengine.New(nil, pol, 100), finding.NewStore(), recon.Surface{},
		[]config.Account{{ID: "alice"}}, config.Budgets{}, pol, []string{target}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: items, Browser: fb, LoginSpec: login})
	return ag, target, fb
}

// One browser login serves BOTH checks: with both classes approved, test_session
// records a session-fixation finding (the SID never rotated) AND a
// session-invalidation finding (the captured session survived logout), each
// native-verified and active.
func TestTestSession_RunsBothChecks(t *testing.T) {
	// The target is only known after the server is up, so build with no plan and
	// set the approved items (both classes) once the target is known.
	ag, target, _ := newSessionAgent(t, nil, true)
	ag.approvedPlan = []plan.Item{
		{Class: "session-fixation", Target: target, Status: plan.StatusApproved},
		{Class: "session-invalidation", Target: target, Status: plan.StatusApproved},
	}

	out, err := ag.dispatch(context.Background(), call("1", "test_session", map[string]string{"target": target}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")

	fs := ag.store.List()
	classes := map[string]finding.Finding{}
	for _, f := range fs {
		classes[f.Class] = f
	}
	require.Contains(t, classes, "session-fixation", "a fixation finding must be stored")
	require.Contains(t, classes, "session-invalidation", "an invalidation finding must be stored")
	for _, c := range []string{"session-fixation", "session-invalidation"} {
		assert.False(t, classes[c].Unverified, c+" is native-verified")
		assert.True(t, classes[c].Active, c+" must be flagged active")
		assert.NotEmpty(t, classes[c].Evidence, c+" must carry evidence")
	}
}

// With no account carrying a BrowserLogin, test_session is a no-op: no login is
// attempted, no finding is stored, and nothing crashes.
func TestTestSession_NoBrowserLoginNoOp(t *testing.T) {
	ag, target, fb := newSessionAgent(t, nil, false)
	ag.approvedPlan = []plan.Item{
		{Class: "session-fixation", Target: target, Status: plan.StatusApproved},
		{Class: "session-invalidation", Target: target, Status: plan.StatusApproved},
	}

	out, err := ag.dispatch(context.Background(), call("1", "test_session", map[string]string{"target": target}))
	require.NoError(t, err)
	assert.Empty(t, ag.store.List(), "no finding without a configured BrowserLogin")
	assert.Empty(t, fb.Rendered, "no browser action without a configured BrowserLogin")
	assert.NotContains(t, out, "refused")
}

// Only the approved class runs: with session-invalidation approved but NOT
// session-fixation, the fixation check must be skipped (gate-refused silently),
// so only the invalidation finding is stored even though the fixation condition
// holds.
func TestTestSession_OnlyApprovedClassRuns(t *testing.T) {
	ag, target, _ := newSessionAgent(t, nil, true)
	ag.approvedPlan = []plan.Item{
		{Class: "session-invalidation", Target: target, Status: plan.StatusApproved},
	}

	out, err := ag.dispatch(context.Background(), call("1", "test_session", map[string]string{"target": target}))
	require.NoError(t, err)

	fs := ag.store.List()
	for _, f := range fs {
		assert.NotEqual(t, "session-fixation", f.Class, "fixation is not approved and must not run")
	}
	var invFound bool
	for _, f := range fs {
		if f.Class == "session-invalidation" {
			invFound = true
		}
	}
	assert.True(t, invFound, "the approved invalidation check must run and record")
	_ = out
}

// With NEITHER session class approved, test_session must not touch the shared
// execute browser at all: no login, no render, no identity reset — so it never
// clobbers the identity a later run_dom_xss relies on. The restore hook must also
// not fire (nothing was changed to restore).
func TestTestSession_NoLoginWhenNoClassApproved(t *testing.T) {
	ag, target, fb := newSessionAgent(t, nil, true)
	ag.approvedPlan = nil // neither session-fixation nor session-invalidation approved
	reauthCalled := false
	ag.reauthBrowser = func(context.Context) { reauthCalled = true }

	out, err := ag.dispatch(context.Background(), call("1", "test_session", map[string]string{"target": target}))
	require.NoError(t, err)
	assert.Empty(t, fb.Rendered, "neither class approved: the shared browser must never render or log in")
	assert.False(t, reauthCalled, "no login happened, so no identity restore must run")
	assert.Empty(t, ag.store.List(), "no findings when nothing is approved")
	assert.NotContains(t, out, "refused")
}

// After the session checks (whose login resets the jar and whose invalidation
// logout logs the shared browser out), test_session must re-authenticate the
// shared execute browser so a later run_dom_xss is logged in again. The restore
// runs AFTER the checks, so the final action driven on the shared browser is a
// fresh login.
func TestTestSession_ReauthenticatesSharedBrowser(t *testing.T) {
	ag, target, fb := newSessionAgent(t, nil, true)
	ag.approvedPlan = []plan.Item{
		{Class: "session-fixation", Target: target, Status: plan.StatusApproved},
		{Class: "session-invalidation", Target: target, Status: plan.StatusApproved},
	}
	reauthCalled := false
	ag.reauthBrowser = func(c context.Context) {
		// The production hook re-authenticates the SHARED execute browser; model
		// that by re-driving this same fake browser's login as the final action.
		_, _ = browserrecon.Login(c, fb, ag.loginSpec)
		reauthCalled = true
	}

	_, err := ag.dispatch(context.Background(), call("1", "test_session", map[string]string{"target": target}))
	require.NoError(t, err)
	assert.True(t, reauthCalled, "the shared browser must be re-authenticated after the session checks")
	require.NotEmpty(t, fb.Rendered)
	assert.Equal(t, ag.loginSpec.URL, fb.Rendered[len(fb.Rendered)-1],
		"the final action on the shared browser must be the re-authentication login")
}

// The restore hook must fire even when the session login itself fails: it is
// registered BEFORE LoginWithBaseline, so an identity half-reset by a failed
// login (RenderLive clears the jar before the submit that then errors) is still
// restored. One class is approved, so login is attempted; the login page is
// removed so LoginWithBaseline errors.
func TestTestSession_RestoresIdentityWhenLoginFails(t *testing.T) {
	ag, target, fb := newSessionAgent(t, nil, true)
	ag.approvedPlan = []plan.Item{
		{Class: "session-fixation", Target: target, Status: plan.StatusApproved},
	}
	delete(fb.Pages, ag.loginSpec.URL) // LoginWithBaseline now errors (no login page)
	reauthCalled := false
	ag.reauthBrowser = func(context.Context) { reauthCalled = true }

	out, err := ag.dispatch(context.Background(), call("1", "test_session", map[string]string{"target": target}))
	require.NoError(t, err)
	assert.True(t, reauthCalled, "the restore hook must fire even when the session login fails")
	assert.Empty(t, ag.store.List(), "a failed login records nothing")
	assert.NotContains(t, out, "refused")
}

// Closure threading for the invalidation confirm step: when the engagement's
// logout leaves the browser's jar STILL carrying the live session cookie (a
// silently-failed logout), the post-logout cookies authenticate, so the check
// must treat invalidation as inconclusive and record NO finding. This exercises
// the real test_session -> Logout -> CheckSessionInvalidation path end to end.
func TestTestSession_LogoutIneffectiveNoInvalidationFinding(t *testing.T) {
	ag, target, fb := newSessionAgent(t, nil, true)
	ag.approvedPlan = []plan.Item{
		{Class: "session-invalidation", Target: target, Status: plan.StatusApproved},
	}
	// The /logout page's post-navigation session STILL carries session=FIXED, so
	// Logout returns the live cookie: logout did not deauthenticate.
	base := strings.TrimSuffix(target, "/account")
	fb.Pages[base+"/logout"] = browserrecon.FakePage{
		Sess: browserrecon.Session{Cookies: []*http.Cookie{{Name: "session", Value: "FIXED"}}},
	}

	_, err := ag.dispatch(context.Background(), call("1", "test_session", map[string]string{"target": target}))
	require.NoError(t, err)
	for _, f := range ag.store.List() {
		assert.NotEqual(t, "session-invalidation", f.Class,
			"logout did not deauthenticate (post-logout cookies still work): invalidation is inconclusive, no finding")
	}
}

// --- test_rate_limit ---------------------------------------------------------

// newRateLimitAgent builds an execute-phase agent wired to a FakeBrowser with a
// drivable login page and a configured BrowserLogin, so test_rate_limit's no-op
// and gate guards can be exercised. The server rejects every login (401), and
// the engine is fresh so RequestsUsed() proves a refusal sent nothing. It
// returns the agent, the fake browser, the engine, and the configured login URL
// (the tool-derived gate/record target).
func newRateLimitAgent(t *testing.T, items []plan.Item, allowDestructive bool) (*Agent, *browserrecon.FakeBrowser, *httpengine.Engine, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid credentials"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	loginURL := srv.URL + "/login"
	fb := browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{
		loginURL: sessionLoginPage(),
	})
	eng := httpengine.New(nil, pol, 100)
	login := config.LoginSpec{URL: loginURL, Username: "u", Password: "p"}
	ag := New(nil, eng, finding.NewStore(), recon.Surface{},
		[]config.Account{{ID: "alice"}}, config.Budgets{}, pol, []string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: items, Browser: fb, LoginSpec: login, AllowDestructive: allowDestructive})
	return ag, fb, eng, loginURL
}

// With allow_destructive OFF, test_rate_limit is refused BEFORE any browser
// action even though an approved missing-rate-limit item is present: the master
// switch dominates. The refusal names allow_destructive and spends zero
// requests, driving no login.
func TestTestRateLimit_RefusesWhenSwitchOff(t *testing.T) {
	ag, fb, eng, loginURL := newRateLimitAgent(t, nil, false)
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit", Target: loginURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, rateLimitGateRefusalPrefix)
	assert.Contains(t, out, "allow_destructive")
	assert.Equal(t, 0, eng.RequestsUsed(), "a switch-off refusal must send no request")
	assert.Empty(t, fb.Rendered, "no browser action on a switch-off refusal")
	assert.Empty(t, ag.store.List(), "no finding may be recorded on refusal")
}

// With the switch ON but NO approved missing-rate-limit item, the execute gate
// refuses before any login: no browser action, zero requests, nothing recorded.
func TestTestRateLimit_RefusesWithoutApprovedItem(t *testing.T) {
	ag, fb, eng, _ := newRateLimitAgent(t, nil, true)
	ag.approvedPlan = nil // nothing approved

	out, err := ag.dispatch(context.Background(), call("1", "test_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Contains(t, out, "missing-rate-limit")
	assert.Empty(t, fb.Rendered, "no login may be driven on a gate refusal")
	assert.Equal(t, 0, eng.RequestsUsed(), "no probe may be sent on a gate refusal")
	assert.Empty(t, ag.store.List())
}

// With a browser present but NO configured login (empty LoginSpec.URL),
// test_rate_limit is a benign no-op: it skips without a refusal, drives no
// browser action, and records nothing — mirroring test_session.
func TestTestRateLimit_NoopWithoutBrowserOrLogin(t *testing.T) {
	ag, fb, _, _ := newRateLimitAgent(t, nil, true)
	ag.loginSpec = config.LoginSpec{} // clear the configured login
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit", Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Empty(t, fb.Rendered, "no browser action without a configured login")
	assert.Empty(t, ag.store.List(), "no finding without a configured login")
}

// The gate's class is the tool-derived "missing-rate-limit" literal: a class (or
// target) field in the model's args can neither steer the gate nor borrow a
// different class's approval. Here only a broken-access-control item is approved
// for the login page, so a test_rate_limit call claiming class=broken-access-
// control is still refused for missing-rate-limit, fail-closed with no login.
func TestTestRateLimit_ClassIsToolDerived(t *testing.T) {
	ag, fb, eng, loginURL := newRateLimitAgent(t, nil, true)
	// Only a DIFFERENT class is approved for the login page.
	ag.approvedPlan = []plan.Item{{Class: "broken-access-control", Target: loginURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_rate_limit", map[string]string{
		"class": "broken-access-control", "target": loginURL,
	}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Contains(t, out, "missing-rate-limit", "the gate must refuse for the tool-derived missing-rate-limit class, not the model's class arg")
	assert.Equal(t, 0, eng.RequestsUsed(), "no probe may be sent on a gate refusal")
	assert.Empty(t, fb.Rendered, "no login on a gate refusal")
}

// End-to-end success path for the tool glue: allow_destructive on, an approved
// missing-rate-limit item for the login page, a FakeBrowser whose login yields a
// capture pointing at an API endpoint that never throttles. test_rate_limit must
// capture -> CheckRateLimit -> recordRateLimitFinding, record exactly one proven
// (not concern) missing-rate-limit finding whose Endpoint is the replayed API
// URL, and the PhaseOptions.RateLimitN override must reach opts.N (so exactly that
// many bad-credential replays are sent past the guard).
func TestTestRateLimit_RecordsFindingOnMissingBrake(t *testing.T) {
	const replayN = 3
	var mu sync.Mutex
	var badCredsHits int // requests with BOTH username and password (the auth-check path)
	// The replay target distinguishes a malformed probe (missing password -> 400)
	// from a bad-credentials probe (401) so the reach-the-auth-check guard passes,
	// and it NEVER throttles, so CheckRateLimit proves a missing brake. A small
	// fixed delay on the 401 path keeps the baseline deterministic so the 3x
	// latency brake cannot trip on sub-millisecond loopback jitter.
	writeJSON := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		if json.NewDecoder(r.Body).Decode(&m) != nil {
			writeJSON(w, http.StatusBadRequest, `{"error":"bad request"}`)
			return
		}
		user, _ := m["username"].(string)
		pass, _ := m["password"].(string)
		if user == "" || pass == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"username and password are required"}`)
			return
		}
		mu.Lock()
		badCredsHits++
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		writeJSON(w, http.StatusUnauthorized, `{"error":"invalid username or password"}`)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})

	loginURL := srv.URL + "/login"         // the browser login PAGE (the gate/record target)
	apiURL := srv.URL + "/rest/user/login" // the captured request the check replays (distinct from the page)
	// A capture whose SubmittedUser is set and present in the body, pointing at the
	// in-scope API endpoint. The default FakePage capture points off-scope and
	// leaves SubmittedUser empty, so it must be set explicitly.
	page := sessionLoginPage()
	page.CapturedLogin = &browserrecon.LoginRequest{
		URL:           apiURL,
		Method:        "POST",
		ContentType:   "application/json",
		Body:          `{"username":"alice","password":"realpw"}`,
		Headers:       map[string]string{"Content-Type": "application/json"},
		UserField:     "username",
		SubmittedUser: "alice",
	}
	fb := browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{loginURL: page})
	eng := httpengine.New(nil, pol, 100)
	login := config.LoginSpec{URL: loginURL, Username: "u", Password: "p"}
	ag := New(nil, eng, finding.NewStore(), recon.Surface{},
		[]config.Account{{ID: "alice"}}, config.Budgets{}, pol, []string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: nil, Browser: fb, LoginSpec: login, AllowDestructive: true, RateLimitN: replayN})
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit", Target: loginURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, "recorded")
	assert.Contains(t, out, "missing-rate-limit")

	// Exactly one missing-rate-limit finding, and it must be PROVEN (not a concern:
	// a degrade would also carry class missing-rate-limit).
	var recorded []finding.Finding
	for _, f := range ag.store.List() {
		if f.Class == "missing-rate-limit" {
			recorded = append(recorded, f)
		}
	}
	require.Len(t, recorded, 1, "exactly one missing-rate-limit finding must be recorded")
	rec := recorded[0]
	require.False(t, rec.Unverified, "the proven finding must not be marked unverified (concern note: %v)", rec.Evidence)
	assert.Empty(t, rec.Verification, "a proven finding carries no concern verification")
	assert.True(t, rec.Active, "a finding produced by executing an approved plan item is active")
	// Endpoint is the replayed API URL (redacted), discriminable from the login page.
	assert.Equal(t, llm.RedactURL(apiURL), rec.Endpoint)

	// The RateLimitN override reached opts.N: replayN proof items, and the server
	// saw exactly 1 guard bad-creds probe + replayN loop attempts past the guard.
	assert.Len(t, rec.Evidence, replayN, "proof must hold exactly RateLimitN attempts")
	mu.Lock()
	assert.Equal(t, replayN+1, badCredsHits, "RateLimitN must drive N loop attempts past the guard (plus the 1 guard bad-creds probe)")
	mu.Unlock()
}

// --- test_reset_rate_limit ---------------------------------------------------

// resetFlowPage returns a FakePage for a password-reset form (email + submit),
// so test_reset_rate_limit's capture path has a drivable page. The refusal and
// no-op guards fire before any capture, so its exact contents do not matter for
// the gate tests.
func resetFlowPage() browserrecon.FakePage {
	return browserrecon.FakePage{
		Form: []browserrecon.FormField{{Selector: "#email", Name: "email", Type: "email"}},
	}
}

// newResetRateLimitAgent builds an execute-phase agent wired to a FakeBrowser
// with a drivable reset page and a configured PasswordResetFlow, so
// test_reset_rate_limit's no-op and gate guards can be exercised. The server
// rejects everything (401) and the engine is fresh so RequestsUsed() proves a
// refusal sent nothing. It returns the agent, the fake browser, the engine, and
// the configured reset URL (the tool-derived gate/record target).
func newResetRateLimitAgent(t *testing.T, items []plan.Item, allowDestructive bool) (*Agent, *browserrecon.FakeBrowser, *httpengine.Engine, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("invalid"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	resetURL := srv.URL + "/forgot"
	fb := browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{
		resetURL: resetFlowPage(),
	})
	eng := httpengine.New(nil, pol, 100)
	reset := config.PasswordResetFlow{URL: resetURL, EmailField: "#email", SubmitField: "#go"}
	ag := New(nil, eng, finding.NewStore(), recon.Surface{},
		[]config.Account{{ID: "alice"}}, config.Budgets{}, pol, []string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: items, Browser: fb, ResetFlow: reset, AllowDestructive: allowDestructive})
	return ag, fb, eng, resetURL
}

// With allow_destructive OFF, test_reset_rate_limit is refused BEFORE any
// browser action even though an approved missing-rate-limit item is present: the
// master switch dominates. The refusal names allow_destructive and spends zero
// requests, driving no browser.
func TestTestResetRateLimit_RefusesWhenSwitchOff(t *testing.T) {
	ag, fb, eng, resetURL := newResetRateLimitAgent(t, nil, false)
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit-reset", Target: resetURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_reset_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, resetRateLimitGateRefusalPrefix)
	assert.Contains(t, out, "allow_destructive")
	assert.Equal(t, 0, eng.RequestsUsed(), "a switch-off refusal must send no request")
	assert.Empty(t, fb.Rendered, "no browser action on a switch-off refusal")
	assert.Empty(t, ag.store.List(), "no finding may be recorded on refusal")
}

// With the switch ON but NO approved missing-rate-limit item, the execute gate
// refuses before any capture: no browser action, zero requests, nothing recorded.
func TestTestResetRateLimit_RefusesWithoutApprovedItem(t *testing.T) {
	ag, fb, eng, _ := newResetRateLimitAgent(t, nil, true)
	ag.approvedPlan = nil // nothing approved

	out, err := ag.dispatch(context.Background(), call("1", "test_reset_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Contains(t, out, "missing-rate-limit-reset", "the gate refuses for the tool-derived reset class")
	assert.Empty(t, fb.Rendered, "no capture may be driven on a gate refusal")
	assert.Equal(t, 0, eng.RequestsUsed(), "no probe may be sent on a gate refusal")
	assert.Empty(t, ag.store.List())
}

// With a browser present but NO configured reset flow (empty ResetFlow.URL),
// test_reset_rate_limit is a benign no-op: it skips without a refusal, drives no
// browser action, and records nothing — mirroring test_rate_limit.
func TestTestResetRateLimit_NoopWithoutBrowserOrResetFlow(t *testing.T) {
	ag, fb, _, _ := newResetRateLimitAgent(t, nil, true)
	ag.resetFlow = config.PasswordResetFlow{} // clear the configured reset flow
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit-reset", Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_reset_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Empty(t, fb.Rendered, "no browser action without a configured reset flow")
	assert.Empty(t, ag.store.List(), "no finding without a configured reset flow")
}

// The gate's class is the tool-derived "missing-rate-limit-reset" literal and the
// target is the configured reset URL: a class (or target) field in the model's
// args can neither steer the gate nor borrow a different class's approval. Here
// only a broken-access-control item is approved for the reset page, so a
// test_reset_rate_limit call claiming class=broken-access-control is still
// refused for missing-rate-limit-reset, fail-closed with no capture.
func TestTestResetRateLimit_ClassIsToolDerived(t *testing.T) {
	ag, fb, eng, resetURL := newResetRateLimitAgent(t, nil, true)
	// Only a DIFFERENT class is approved for the reset page.
	ag.approvedPlan = []plan.Item{{Class: "broken-access-control", Target: resetURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_reset_rate_limit", map[string]string{
		"class": "broken-access-control", "target": resetURL,
	}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Contains(t, out, "missing-rate-limit-reset", "the gate must refuse for the tool-derived missing-rate-limit-reset class, not the model's class arg")
	assert.Equal(t, 0, eng.RequestsUsed(), "no probe may be sent on a gate refusal")
	assert.Empty(t, fb.Rendered, "no capture on a gate refusal")
}

// The CanonTarget-collision fix at the TOOL boundary: with allow_destructive ON
// and an approved LOGIN-class item (missing-rate-limit) whose target IS the reset
// page, test_reset_rate_limit must STILL refuse — the reset gate keys on the
// distinct missing-rate-limit-reset class, so an approved login item never arms
// it. Fail-closed: zero requests, no capture, nothing recorded. This proves the
// no-collision invariant at the tool, not only in plan.Matches.
func TestTestResetRateLimit_LoginItemDoesNotArmReset(t *testing.T) {
	ag, fb, eng, resetURL := newResetRateLimitAgent(t, nil, true)
	// A login-class item approved for the very reset URL the reset tool gates on.
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit", Target: resetURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_reset_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Contains(t, out, "missing-rate-limit-reset", "the reset gate refuses for its own class despite an approved login item at the same URL")
	assert.Equal(t, 0, eng.RequestsUsed(), "no probe may be sent: an approved login item must not arm the reset check")
	assert.Empty(t, fb.Rendered, "no capture may be driven when only a login item is approved")
	assert.Empty(t, ag.store.List(), "nothing recorded: approving login does not arm reset")
}

// End-to-end success path for the reset tool glue (mirrors
// TestTestRateLimit_RecordsFindingOnMissingBrake): allow_destructive on, an
// approved missing-rate-limit-RESET item for the reset page, a FakeBrowser whose
// reset-flow capture (carrying the runtime marker) points at an in-scope API
// endpoint that never throttles. test_reset_rate_limit must
// capture -> CheckResetRateLimit -> recordRateLimitFinding, record exactly one
// proven (not concern) missing-rate-limit-reset finding whose Endpoint is the
// replayed API URL, and NO login-class finding. The PhaseOptions.RateLimitN
// override must reach opts.N.
func TestTestResetRateLimit_RecordsFindingOnMissingBrake(t *testing.T) {
	const replayN = 3
	var mu sync.Mutex
	var wellFormed int // reset requests carrying the email field (the account-lookup path)
	writeJSON := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
	// The canned capture body is form-urlencoded f0=<email>; the malformed probe
	// drops f0 entirely (empty body). So a missing email -> 400 (malformed shape)
	// and a present email -> 404 (bad-email shape): distinct, so the guard passes,
	// and the endpoint NEVER throttles, so a missing brake is proven. The 5ms delay
	// keeps the baseline deterministic so the 3x latency brake cannot trip.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, `{"error":"bad request"}`)
			return
		}
		if r.PostFormValue("f0") == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
			return
		}
		mu.Lock()
		wellFormed++
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		writeJSON(w, http.StatusNotFound, `{"error":"no account with that email"}`)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})

	resetURL := srv.URL + "/forgot"             // the browser reset PAGE (the gate/record target)
	resetAPIURL := srv.URL + "/rest/user/reset" // the captured request the check replays (distinct from the page)
	// The reset page is drivable (an email field + submit) and its canned capture is
	// pointed at the in-scope API endpoint; the runtime-random probe email still
	// flows through the field value, so selectLoginRequest matches the marker.
	page := browserrecon.FakePage{
		Form:           []browserrecon.FormField{{Selector: "#email", Name: "email", Type: "email"}},
		FlowCaptureURL: resetAPIURL,
	}
	fb := browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{resetURL: page})
	eng := httpengine.New(nil, pol, 100)
	reset := config.PasswordResetFlow{URL: resetURL, EmailField: "#email", SubmitField: "#go"}
	ag := New(nil, eng, finding.NewStore(), recon.Surface{},
		[]config.Account{{ID: "alice"}}, config.Budgets{}, pol, []string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: nil, Browser: fb, ResetFlow: reset, AllowDestructive: true, RateLimitN: replayN})
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit-reset", Target: resetURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_reset_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, "recorded")
	assert.Contains(t, out, "missing-rate-limit-reset")

	// Exactly one reset finding, and NO login-class finding (filter with ==, not a
	// substring, since "missing-rate-limit" is a prefix of the reset class).
	var reset_, login int
	var rec finding.Finding
	for _, f := range ag.store.List() {
		switch f.Class {
		case "missing-rate-limit-reset":
			reset_++
			rec = f
		case "missing-rate-limit":
			login++
		}
	}
	require.Equal(t, 1, reset_, "exactly one missing-rate-limit-reset finding must be recorded")
	assert.Equal(t, 0, login, "no login-class finding may be recorded by the reset tool")
	require.False(t, rec.Unverified, "the proven finding must not be marked unverified (concern note: %v)", rec.Evidence)
	assert.Empty(t, rec.Verification, "a proven finding carries no concern verification")
	assert.True(t, rec.Active, "a finding produced by executing an approved plan item is active")
	// Endpoint is the replayed API URL (redacted), discriminable from the reset page.
	assert.Equal(t, llm.RedactURL(resetAPIURL), rec.Endpoint)
	// The Title/Consequence name the password-reset endpoint, with no login wording.
	assert.Equal(t, "Missing rate-limiting on the password-reset endpoint", rec.Title)
	assert.NotContains(t, strings.ToLower(rec.Title+" "+rec.Consequence), "login")

	// The RateLimitN override reached opts.N: replayN proof items, and the server
	// saw exactly 1 guard bad-email probe + replayN loop attempts past the guard.
	assert.Len(t, rec.Evidence, replayN, "proof must hold exactly RateLimitN attempts")
	mu.Lock()
	assert.Equal(t, replayN+1, wellFormed, "RateLimitN must drive N loop attempts past the guard (plus the 1 guard bad-email probe)")
	mu.Unlock()
}

// --- test_registration_rate_limit --------------------------------------------

// registrationFlowPage returns a FakePage for a sign-up form (identity + submit),
// so test_registration_rate_limit's capture path has a drivable page. The refusal
// and no-op guards fire before any capture, so its exact contents do not matter
// for the gate tests.
func registrationFlowPage() browserrecon.FakePage {
	return browserrecon.FakePage{
		Form: []browserrecon.FormField{{Selector: "#email", Name: "email", Type: "email"}},
	}
}

// newRegistrationRateLimitAgent builds an execute-phase agent wired to a
// FakeBrowser with a drivable sign-up page, a configured RegistrationFlow, and a
// LoginSpec whose Username is the operator's OWN identity (the duplicate), so
// test_registration_rate_limit's no-op and gate guards can be exercised. The
// server rejects everything (409) and the engine is fresh so RequestsUsed()
// proves a refusal sent nothing. It returns the agent, the fake browser, the
// engine, and the configured registration URL (the tool-derived gate/record
// target).
func newRegistrationRateLimitAgent(t *testing.T, items []plan.Item, allowDestructive bool) (*Agent, *browserrecon.FakeBrowser, *httpengine.Engine, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte("already exists"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	regURL := srv.URL + "/register"
	fb := browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{
		regURL: registrationFlowPage(),
	})
	eng := httpengine.New(nil, pol, 100)
	reg := config.RegistrationFlow{URL: regURL, IdentityField: "#email", SubmitField: "#go"}
	login := config.LoginSpec{URL: srv.URL + "/login", Username: "dupe@victim.test", Password: "p"}
	ag := New(nil, eng, finding.NewStore(), recon.Surface{},
		[]config.Account{{ID: "alice"}}, config.Budgets{}, pol, []string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: items, Browser: fb, LoginSpec: login, RegistrationFlow: reg, AllowDestructive: allowDestructive})
	return ag, fb, eng, regURL
}

// With a browser and a configured registration flow present but NO login
// identity (empty loginSpec.Username), test_registration_rate_limit is a benign
// no-op: there is no identity to self-duplicate, so it skips without a refusal,
// drives no browser action, sends no request, and records nothing — even with
// allow_destructive ON and an approved registration item present.
func TestTestRegistrationRateLimit_NoIdentity_Skips(t *testing.T) {
	ag, fb, eng, regURL := newRegistrationRateLimitAgent(t, nil, true)
	ag.loginSpec = config.LoginSpec{} // clear the login identity: nothing to duplicate
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit-registration", Target: regURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_registration_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.NotContains(t, out, "refused")
	assert.Empty(t, fb.Rendered, "no browser action without a login identity to duplicate")
	assert.Equal(t, 0, eng.RequestsUsed(), "no request may be sent without a login identity")
	assert.Empty(t, ag.store.List(), "no finding without a login identity")
}

// With allow_destructive OFF, test_registration_rate_limit is refused BEFORE any
// browser action even though an approved missing-rate-limit-registration item is
// present: the master switch dominates. The refusal names allow_destructive and
// spends zero requests, driving no browser.
func TestTestRegistrationRateLimit_AllowDestructiveOff_Refuses(t *testing.T) {
	ag, fb, eng, regURL := newRegistrationRateLimitAgent(t, nil, false)
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit-registration", Target: regURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_registration_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, registrationRateLimitGateRefusalPrefix)
	assert.Contains(t, out, "allow_destructive")
	assert.Equal(t, 0, eng.RequestsUsed(), "a switch-off refusal must send no request")
	assert.Empty(t, fb.Rendered, "no browser action on a switch-off refusal")
	assert.Empty(t, ag.store.List(), "no finding may be recorded on refusal")
}

// The CanonTarget-collision fix at the TOOL boundary: with allow_destructive ON
// and an approved LOGIN-class item (missing-rate-limit) whose target IS the
// registration page, test_registration_rate_limit must STILL refuse — the
// registration gate keys on the distinct missing-rate-limit-registration class,
// so an approved login item never arms it. Fail-closed: zero requests, no
// capture, nothing recorded. Mirrors TestTestResetRateLimit_LoginItemDoesNotArmReset.
func TestTestRegistrationRateLimit_LoginItemDoesNotArmRegistration(t *testing.T) {
	ag, fb, eng, regURL := newRegistrationRateLimitAgent(t, nil, true)
	// A login-class item approved for the very registration URL the tool gates on.
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit", Target: regURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_registration_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, gateRefusalPrefix)
	assert.Contains(t, out, "missing-rate-limit-registration", "the registration gate refuses for its own class despite an approved login item at the same URL")
	assert.Equal(t, 0, eng.RequestsUsed(), "no probe may be sent: an approved login item must not arm the registration check")
	assert.Empty(t, fb.Rendered, "no capture may be driven when only a login item is approved")
	assert.Empty(t, ag.store.List(), "nothing recorded: approving login does not arm registration")
}

// End-to-end success path for the registration tool glue (mirrors
// TestTestResetRateLimit_RecordsFindingOnMissingBrake): allow_destructive on, an
// approved missing-rate-limit-REGISTRATION item for the registration page, a
// FakeBrowser whose sign-up capture (carrying the operator's own duplicate
// identity as the marker) points at an in-scope API endpoint that never throttles
// and never creates (a uniqueness 409). test_registration_rate_limit must
// capture -> CheckRegistrationRateLimit -> recordRateLimitFinding, record exactly
// one proven (not concern) missing-rate-limit-registration finding whose Endpoint
// is the replayed API URL, and NO login/reset-class finding. The
// PhaseOptions.RateLimitN override must reach opts.N.
func TestTestRegistrationRateLimit_RecordsFindingOnMissingBrake(t *testing.T) {
	const replayN = 3
	var mu sync.Mutex
	var wellFormed int // sign-up requests carrying the identity field (the uniqueness path)
	writeJSON := func(w http.ResponseWriter, status int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
	// The canned capture body is form-urlencoded f0=<identity>; the malformed probe
	// drops f0 entirely (empty body). So a missing identity -> 400 (malformed shape)
	// and a present identity -> 409 (duplicate/uniqueness shape, NEVER a 2xx so no
	// account is created): distinct, so the guard passes, and the endpoint NEVER
	// throttles, so a missing brake is proven. The 5ms delay keeps the baseline
	// deterministic so the 3x latency brake cannot trip.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			writeJSON(w, http.StatusBadRequest, `{"error":"bad request"}`)
			return
		}
		if r.PostFormValue("f0") == "" {
			writeJSON(w, http.StatusBadRequest, `{"error":"email is required"}`)
			return
		}
		mu.Lock()
		wellFormed++
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		writeJSON(w, http.StatusConflict, `{"error":"an account with that email already exists"}`)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})

	regURL := srv.URL + "/register"              // the browser sign-up PAGE (the gate/record target)
	regAPIURL := srv.URL + "/rest/user/register" // the captured request the check replays (distinct from the page)
	// The sign-up page is drivable (an email field + submit) and its canned capture
	// is pointed at the in-scope API endpoint; the operator's own duplicate identity
	// still flows through the field value, so selectLoginRequest matches the marker.
	page := browserrecon.FakePage{
		Form:           []browserrecon.FormField{{Selector: "#email", Name: "email", Type: "email"}},
		FlowCaptureURL: regAPIURL,
	}
	fb := browserrecon.NewFakeBrowser(map[string]browserrecon.FakePage{regURL: page})
	eng := httpengine.New(nil, pol, 100)
	reg := config.RegistrationFlow{URL: regURL, IdentityField: "#email", SubmitField: "#go"}
	login := config.LoginSpec{URL: srv.URL + "/login", Username: "dupe@victim.test", Password: "p"}
	ag := New(nil, eng, finding.NewStore(), recon.Surface{},
		[]config.Account{{ID: "alice"}}, config.Budgets{}, pol, []string{srv.URL}, "", nil, NetworkOptions{},
		PhaseOptions{Phase: "execute", Plan: nil, Browser: fb, LoginSpec: login, RegistrationFlow: reg, AllowDestructive: true, RateLimitN: replayN})
	ag.approvedPlan = []plan.Item{{Class: "missing-rate-limit-registration", Target: regURL, Status: plan.StatusApproved}}

	out, err := ag.dispatch(context.Background(), call("1", "test_registration_rate_limit", map[string]string{}))
	require.NoError(t, err)
	assert.Contains(t, out, "recorded")
	assert.Contains(t, out, "missing-rate-limit-registration")

	// Exactly one registration finding, and NO login/reset-class finding (filter
	// with ==, not a substring, since "missing-rate-limit" is a prefix of the
	// registration class).
	var registration, loginOrReset int
	var rec finding.Finding
	for _, f := range ag.store.List() {
		switch f.Class {
		case "missing-rate-limit-registration":
			registration++
			rec = f
		case "missing-rate-limit", "missing-rate-limit-reset":
			loginOrReset++
		}
	}
	require.Equal(t, 1, registration, "exactly one missing-rate-limit-registration finding must be recorded")
	assert.Equal(t, 0, loginOrReset, "no login/reset-class finding may be recorded by the registration tool")
	require.False(t, rec.Unverified, "the proven finding must not be marked unverified (concern note: %v)", rec.Evidence)
	assert.Empty(t, rec.Verification, "a proven finding carries no concern verification")
	assert.True(t, rec.Active, "a finding produced by executing an approved plan item is active")
	// Endpoint is the replayed API URL (redacted), discriminable from the sign-up page.
	assert.Equal(t, llm.RedactURL(regAPIURL), rec.Endpoint)
	// The Title names the registration endpoint.
	assert.Equal(t, "Missing rate-limiting on the registration endpoint", rec.Title)

	// The RateLimitN override reached opts.N: replayN proof items, and the server
	// saw exactly 1 guard duplicate probe + replayN loop attempts past the guard.
	assert.Len(t, rec.Evidence, replayN, "proof must hold exactly RateLimitN attempts")
	mu.Lock()
	assert.Equal(t, replayN+1, wellFormed, "RateLimitN must drive N loop attempts past the guard (plus the 1 guard duplicate probe)")
	mu.Unlock()
}

func newPromptableAgent(t *testing.T) *Agent {
	t.Helper()
	pol := policy.New(config.Scope{}, config.PolicyConfig{})
	a := New(nil, httpengine.New(nil, pol, 20), finding.NewStore(), recon.Surface{}, nil,
		config.Budgets{}, pol, nil, "", nil, NetworkOptions{}, PhaseOptions{Promptable: true})
	a.SetDiscoverer(func(_ context.Context, _ *httpengine.Engine, urls []string, _ string) (recon.Surface, error) {
		return recon.Surface{Endpoints: append([]string(nil), urls...)}, nil
	})
	return a
}

func newConfiguredAgent(t *testing.T) *Agent {
	t.Helper()
	a := newPromptableAgent(t)
	a.SetScope([]string{"in.test"}, nil)
	require.NoError(t, a.SetTargets([]string{"http://in.test/"}))
	a.surface = recon.Surface{Endpoints: []string{"http://in.test/x"}}
	return a
}

func TestAgent_CheckToolRefusedBeforeConfigured(t *testing.T) {
	a := newPromptableAgent(t)
	_, err := a.DispatchTool(context.Background(), "test_sqli", mustJSONArgs(map[string]string{"url": "http://h/x", "param": "q"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "engagement not configured")
}

func TestAgent_SetTargets_RejectsOutOfScope(t *testing.T) {
	a := newPromptableAgent(t)
	a.SetScope([]string{"in.test"}, nil)
	assert.Error(t, a.SetTargets([]string{"http://out.test/"}))
	assert.NoError(t, a.SetTargets([]string{"http://in.test/"}))
}

func TestAgent_CompareAccess_RequiresTwoAccounts(t *testing.T) {
	a := newConfiguredAgent(t)
	a.AddAccount(config.Account{ID: "a"})
	_, err := a.DispatchTool(context.Background(), "compare_access", mustJSONArgs(map[string]string{"owner_id": "a", "other_id": "b", "url": "http://in.test/x"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires 2 accounts")
}

func mustJSONArgs(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func TestRetarget_ResetsFindingsKeepsBudget(t *testing.T) {
	a := newConfiguredAgent(t)
	a.SetScope([]string{"in.test", "other.test"}, nil)
	a.Store().Add(context.Background(), finding.Finding{Class: "xss", Endpoint: "http://in.test/x", Title: "t"})
	a.discoveredHosts = []string{"sub.in.test"}
	require.True(t, a.eng.TakeRequest())
	used := a.RequestsUsed()
	require.Equal(t, 1, used)

	require.NoError(t, a.SetTargets([]string{"http://other.test/"}))
	assert.Empty(t, a.Store().List())
	assert.Empty(t, a.discoveredHosts)
	assert.Equal(t, []string{"http://other.test/"}, a.surface.Endpoints)
	assert.True(t, a.Configured())
	assert.Equal(t, used, a.RequestsUsed())
}

func TestSetTargets_SameHostKeepsFindings(t *testing.T) {
	a := newConfiguredAgent(t)
	a.Store().Add(context.Background(), finding.Finding{Class: "xss", Endpoint: "http://in.test/x", Title: "t"})
	require.NoError(t, a.SetTargets([]string{"http://in.test/other"}))
	assert.Len(t, a.Store().List(), 1)
}

func TestSetTargets_DiscoveryRunsUnlocked(t *testing.T) {
	a := newPromptableAgent(t)
	a.SetScope([]string{"in.test"}, nil)
	a.SetDiscoverer(func(_ context.Context, _ *httpengine.Engine, _ []string, _ string) (recon.Surface, error) {
		a.SetAllowDestructive(true) // would deadlock if a.mu were held
		return recon.Surface{Endpoints: []string{"http://in.test/x"}}, nil
	})
	require.NoError(t, a.SetTargets([]string{"http://in.test/"}))
	assert.True(t, a.Configured())
}

func TestRetarget_PortChangeResetsStoreAndSurfaceKeepsBudget(t *testing.T) {
	a := newPromptableAgent(t)
	a.SetScope([]string{"localhost"}, nil)
	require.NoError(t, a.SetTargets([]string{"http://localhost:3000/"}))
	a.Store().Add(context.Background(), finding.Finding{Class: "xss", Endpoint: "http://localhost:3000/x", Title: "t"})
	require.True(t, a.eng.TakeRequest())
	used := a.RequestsUsed()

	require.NoError(t, a.SetTargets([]string{"http://localhost:8080/"}))
	assert.Empty(t, a.Store().List(), "different port is a different target")
	assert.Equal(t, []string{"http://localhost:8080/"}, a.Surface().Endpoints)
	assert.Equal(t, used, a.RequestsUsed())
}

func TestSetTargets_HostChangeResetsAllowDestructive(t *testing.T) {
	a := newConfiguredAgent(t)
	a.SetScope([]string{"in.test", "other.test"}, nil)
	a.SetAllowDestructive(true)
	require.NoError(t, a.SetTargets([]string{"http://in.test/other"}))
	assert.True(t, a.AllowDestructive(), "same host set keeps it")
	require.NoError(t, a.SetTargets([]string{"http://other.test/"}))
	assert.False(t, a.AllowDestructive())
}
