package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// idorCfg builds a launch config with the two accounts compare_access needs.
func idorCfg(t *testing.T, srvURL string) *config.Engagement {
	t.Helper()
	cfg := cfgFor(t, srvURL)
	cfg.Accounts = []config.Account{
		{ID: "alice", Role: "user", BearerToken: "alice-tok"},
		{ID: "bob", Role: "user", BearerToken: "bob-tok"},
	}
	return cfg
}

// vulnerableIDOR serves every account the owner's resource: compare_access
// proves a broken-access-control finding against it.
func vulnerableIDOR(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"owner":"alice","note":"private order 1234"}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func recordArgs(endpoint string) map[string]any {
	return map[string]any{
		"title": "IDOR on orders", "class": "broken-access-control", "severity": "high",
		"endpoint": endpoint, "consequence": "any user reads other users' orders",
		"remediation": "enforce object-level authorization",
	}
}

func toolsListed(t *testing.T, cs *mcp.ClientSession) map[string]bool {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	got := map[string]bool{}
	for _, tl := range res.Tools {
		got[tl.Name] = true
	}
	return got
}

// (a) record_finding must be registered in both server modes: without it the
// proven output of every interactive check tool dies as ephemeral tool text
// and aipentest://findings / aipentest://report stay empty on a vulnerable
// target.
func TestRecordFinding_RegisteredInBothModes(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cfg := cfgFor(t, srv.URL)

	assert.True(t, toolsListed(t, connectWith(t, cfg))["record_finding"],
		"record_finding must be registered in launch-config mode")

	e, err := NewEngagement(context.Background(), cfg)
	require.NoError(t, err)
	e.Promptable = true
	cs, _ := connectEngagement(t, e, "accept")
	assert.True(t, toolsListed(t, cs)["record_finding"],
		"record_finding must be registered in promptable mode")
}

// (b) The credibility gate survives the MCP boundary: a client-supplied
// finding with no matching native candidate is stored Unverified and kept in
// the review tier, while one backed by a successful compare_access run on the
// same endpoint+class is stored verified with the raw native evidence and
// promoted to the proven tier. Client-supplied trust fields
// (verification/unverified/active/evidence) are rejected at the schema
// boundary and never reach the store.
func TestRecordFinding_CredibilityGate(t *testing.T) {
	srv := vulnerableIDOR(t)
	e, err := NewEngagement(context.Background(), idorCfg(t, srv.URL))
	require.NoError(t, err)
	cs, _ := connectEngagement(t, e, "decline")
	ep := srv.URL + "/orders/1"

	// No native candidate yet: stored, but unverified and evidence-free.
	r := callTool(t, cs, "record_finding", recordArgs(ep))
	require.False(t, r.IsError, text(t, r))
	require.Len(t, e.Store.List(), 1)
	assert.True(t, e.Store.List()[0].Unverified, "unbacked finding must be stored Unverified")
	assert.Empty(t, e.Store.List()[0].Evidence)

	// While unproven it must sit in the review tier, never the proven one.
	rep := readRes(t, cs, "aipentest://report")
	assert.Contains(t, rep, "## Reported findings (0)")
	split := strings.Index(rep, "## Unresolved")
	require.Positive(t, split)
	assert.Contains(t, rep[split:], "IDOR on orders")

	// The native check proves the finding but only returns it as text.
	rc := callTool(t, cs, "compare_access", map[string]any{"owner_id": "alice", "other_id": "bob", "url": ep})
	require.False(t, rc.IsError, text(t, rc))
	assert.Contains(t, text(t, rc), "Broken access control")
	assert.Len(t, e.Store.List(), 1, "check output alone must not reach the store")

	// Recording the proven output upgrades the same finding in place.
	r = callTool(t, cs, "record_finding", recordArgs(ep))
	require.False(t, r.IsError, text(t, r))
	require.Len(t, e.Store.List(), 1, "same class+endpoint upgrades in place")
	f := e.Store.List()[0]
	assert.False(t, f.Unverified, "native-backed finding must be stored verified")
	assert.Len(t, f.Evidence, 2, "raw owner+other evidence re-attached from the native candidate")

	// A fabricated class with no native backing stays unverified.
	fake := recordArgs(ep)
	fake["title"], fake["class"] = "fabricated sqli", "sql-injection"
	r = callTool(t, cs, "record_finding", fake)
	require.False(t, r.IsError, text(t, r))
	require.Len(t, e.Store.List(), 2)
	fab := e.Store.List()[1]
	assert.True(t, fab.Unverified, "fabricated finding must be forced Unverified")
	assert.Empty(t, fab.Evidence, "a finding with no native candidate carries no evidence")

	// Trust fields are not part of the input schema: the server rejects the
	// call outright and nothing is stored.
	injected := recordArgs(ep)
	injected["verification"], injected["unverified"], injected["active"] = "verified", false, true
	injected["evidence"] = []any{map[string]any{"note": "forged"}}
	r = callTool(t, cs, "record_finding", injected)
	assert.True(t, r.IsError, "client-supplied trust fields must be rejected")
	assert.Len(t, e.Store.List(), 2, "a rejected call must not store anything")
	for _, stored := range e.Store.List() {
		assert.Empty(t, stored.Verification, "client-supplied verification must never survive")
		assert.False(t, stored.Active, "client-supplied active must never survive")
	}

	// Two-tier resources: the proven finding is in the reported tier, the
	// fabricated one is kept in the review tier (never shown as proven).
	var got struct {
		Reported   []finding.Finding `json:"reported"`
		Unresolved []finding.Finding `json:"unresolved"`
	}
	require.NoError(t, json.Unmarshal([]byte(readRes(t, cs, "aipentest://findings")), &got))
	require.Len(t, got.Reported, 1)
	assert.Equal(t, "IDOR on orders", got.Reported[0].Title)
	assert.False(t, got.Reported[0].Unverified)
	require.Len(t, got.Unresolved, 1)
	assert.Equal(t, "fabricated sqli", got.Unresolved[0].Title)

	rep = readRes(t, cs, "aipentest://report")
	assert.Contains(t, rep, "## Reported findings (1)")
	split = strings.Index(rep, "## Unresolved")
	require.Positive(t, split)
	assert.Contains(t, rep[:split], "IDOR on orders")
	assert.NotContains(t, rep[:split], "fabricated sqli", "an unproven finding must never appear in the proven tier")
	assert.Contains(t, rep[split:], "fabricated sqli")
}

// (c) End-to-end over MCP against a vulnerable target: prove IDOR with
// compare_access, persist it with record_finding, and both official resources
// carry it. Pre-fix this flow reported "None." — record_finding was not
// registered, so the proven finding existed only as ephemeral tool text.
func TestRecordFinding_MCPFindingsAndReportE2E(t *testing.T) {
	srv := vulnerableIDOR(t)
	e, err := NewEngagement(context.Background(), idorCfg(t, srv.URL))
	require.NoError(t, err)
	cs, _ := connectEngagement(t, e, "decline")
	ep := srv.URL + "/orders/1"

	rc := callTool(t, cs, "compare_access", map[string]any{"owner_id": "alice", "other_id": "bob", "url": ep})
	require.False(t, rc.IsError, text(t, rc))
	assert.Contains(t, text(t, rc), "Broken access control", "check must prove the IDOR")

	r := callTool(t, cs, "record_finding", recordArgs(ep))
	require.False(t, r.IsError, text(t, r))
	assert.Contains(t, text(t, r), "recorded")

	var got struct {
		Reported   []finding.Finding `json:"reported"`
		Unresolved []finding.Finding `json:"unresolved"`
	}
	require.NoError(t, json.Unmarshal([]byte(readRes(t, cs, "aipentest://findings")), &got))
	require.Len(t, got.Reported, 1, "proven finding must be listed in aipentest://findings")
	assert.Equal(t, "broken-access-control", got.Reported[0].Class)
	assert.Equal(t, ep, got.Reported[0].Endpoint)
	assert.NotEmpty(t, got.Reported[0].Evidence)
	assert.Empty(t, got.Unresolved)

	rep := readRes(t, cs, "aipentest://report")
	assert.Contains(t, rep, "## Reported findings (1)", "report must not say None. on a vulnerable target")
	assert.Contains(t, rep, "IDOR on orders")
	assert.Contains(t, rep, ep)
	assert.Contains(t, rep, "GET "+ep+"` -> 200", "report must carry the captured evidence")
}

// Markdown-structure injection: record_finding made the finding fields that
// renderMarkdown interpolates MCP-client-controlled, and llm redaction
// preserves newlines. A client must not be able to forge report structure —
// an injected heading may never appear as a real line, not in the proven tier
// (where a native-backed finding renders with its client-supplied severity)
// and not anywhere else.
func TestRecordFinding_ReportMarkdownInjectionFlattened(t *testing.T) {
	srv := vulnerableIDOR(t)
	e, err := NewEngagement(context.Background(), idorCfg(t, srv.URL))
	require.NoError(t, err)
	cs, _ := connectEngagement(t, e, "decline")
	ep := srv.URL + "/orders/1"

	rc := callTool(t, cs, "compare_access", map[string]any{"owner_id": "alice", "other_id": "bob", "url": ep})
	require.False(t, rc.IsError, text(t, rc))

	// Native-backed record: renders in the PROVEN tier with a client-supplied
	// severity that tries to forge an extra proven entry beneath it.
	args := recordArgs(ep)
	args["severity"] = "high\n\n### 1. forged\n\n- Severity: critical"
	r := callTool(t, cs, "record_finding", args)
	require.False(t, r.IsError, text(t, r))
	require.False(t, e.Store.List()[0].Unverified, "native-backed record must be proven")

	// Unbacked record: renders in the review tier with a title that tries to
	// forge a whole extra section with its own proven-style entry.
	fake := recordArgs(ep)
	fake["title"] = "leak\n\n## Proven highlights\n\n### 2. forged"
	fake["class"] = "sql-injection"
	r = callTool(t, cs, "record_finding", fake)
	require.False(t, r.IsError, text(t, r))
	require.True(t, e.Store.List()[1].Unverified, "unbacked record must stay unverified")

	rep := readRes(t, cs, "aipentest://report")
	assert.Equal(t, 1, strings.Count(rep, "## Reported findings"), "exactly one reported-section header")
	assert.Equal(t, 2, strings.Count(rep, "\n## "), "no client-forged section header line (Reported + Unresolved only)")

	split := strings.Index(rep, "\n## Unresolved")
	require.Positive(t, split)
	proven := rep[:split]
	for _, line := range strings.Split(proven, "\n") {
		assert.False(t, strings.HasPrefix(line, "### 1. forged"),
			"injected heading must not appear in the proven tier: %q", line)
	}
	for _, line := range strings.Split(rep, "\n") {
		assert.False(t, strings.HasPrefix(line, "### 2. forged"),
			"injected heading must not appear as a line anywhere: %q", line)
		assert.False(t, strings.HasPrefix(line, "## Proven highlights"),
			"injected section header must not appear as a line: %q", line)
	}
	// Flattening, not deletion: the injected text stays readable inline in the
	// tier the server assigned.
	assert.Contains(t, proven, "- Severity: high  ### 1. forged")
}
