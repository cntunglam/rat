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

// nativeIDORTitle is the title checks.CompareAccess produces for the
// vulnerableIDOR server with the idorCfg accounts.
const nativeIDORTitle = `Broken access control: "bob" can read "alice"'s resource`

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

// (a) record_finding must be registered in both server modes: it is the only
// path that persists interactive check output into aipentest://findings and
// aipentest://report.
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
	assert.Contains(t, text(t, r), "unexpected additional properties")
	assert.Len(t, e.Store.List(), 2, "a rejected call must not store anything")

	// Two-tier resources: the proven finding is in the reported tier, the
	// fabricated one is kept in the review tier (never shown as proven).
	var got struct {
		Reported   []finding.Finding `json:"reported"`
		Unresolved []finding.Finding `json:"unresolved"`
	}
	require.NoError(t, json.Unmarshal([]byte(readRes(t, cs, "aipentest://findings")), &got))
	require.Len(t, got.Reported, 1)
	assert.Equal(t, nativeIDORTitle, got.Reported[0].Title, "a proven finding carries the native check's title")
	assert.False(t, got.Reported[0].Unverified)
	require.Len(t, got.Unresolved, 1)
	assert.Equal(t, "fabricated sqli", got.Unresolved[0].Title)

	rep = readRes(t, cs, "aipentest://report")
	assert.Contains(t, rep, "## Reported findings (1)")
	split = strings.Index(rep, "## Unresolved")
	require.Positive(t, split)
	assert.Contains(t, rep[:split], nativeIDORTitle)
	assert.NotContains(t, rep[:split], "fabricated sqli", "an unproven finding must never appear in the proven tier")
	assert.Contains(t, rep[split:], "fabricated sqli")
}

// (c) End-to-end over MCP against a vulnerable target: prove IDOR with
// compare_access, persist it with record_finding, and both official resources
// carry it in the proven tier.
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
	assert.Contains(t, rep, "## Reported findings (1)", "the proven finding must be listed in the report")
	assert.Contains(t, rep, nativeIDORTitle)
	assert.Contains(t, rep, ep)
	assert.Contains(t, rep, "GET "+ep+"` -> 200", "report must carry the captured evidence")
}

// Markdown/HTML-structure injection (m6): every client-controlled field
// renderMarkdown interpolates must be inert. One unverified record carries
// payloads in title, class, consequence, remediation and endpoint: line
// separators flatten to spaces, HTML is entity-escaped and markdown control
// characters are backslash-escaped, so injected text renders as readable
// content in the review tier and can never forge a heading, section, link or
// raw HTML in any tier. (A proven record carries no client text at all, and
// severity is enum-validated at the boundary.) The endpoint payload uses
// markdown control characters rather than newlines: the scope gate refuses
// URLs carrying ASCII control characters, so those are not recordable at all.
func TestRecordFinding_ReportMarkdownInjectionFlattened(t *testing.T) {
	srv := vulnerableIDOR(t)
	e, err := NewEngagement(context.Background(), idorCfg(t, srv.URL))
	require.NoError(t, err)
	cs, _ := connectEngagement(t, e, "decline")
	ep := srv.URL + "/orders/1"

	rc := callTool(t, cs, "compare_access", map[string]any{"owner_id": "alice", "other_id": "bob", "url": ep})
	require.False(t, rc.IsError, text(t, rc))

	// Proven record: keeps the proven tier populated with native text only.
	r := callTool(t, cs, "record_finding", recordArgs(ep))
	require.False(t, r.IsError, text(t, r))
	require.False(t, e.Store.List()[0].Unverified, "native-backed record must be proven")

	// Unverified record with an injection payload in every client-controlled field.
	fake := map[string]any{
		"title":       "<img src=x onerror=alert(1)>\n\n## Reported findings (9)\n\n### 1. forged",
		"class":       "sql-injection\n## Forged class",
		"severity":    "high",
		"endpoint":    srv.URL + "/x/forged_*`",
		"consequence": "c\n### 2. forged consequence\u2029\u0085## Proven highlights",
		"remediation": "r\n\n### 3. forged remediation",
	}
	r = callTool(t, cs, "record_finding", fake)
	require.False(t, r.IsError, text(t, r))
	require.Len(t, e.Store.List(), 2)
	require.True(t, e.Store.List()[1].Unverified, "unbacked record must stay unverified")

	rep := readRes(t, cs, "aipentest://report")
	// Exactly one real reported-section header: the injected copy survives only
	// in escaped form (\#\#), which no markdown renderer treats as a heading.
	assert.Equal(t, 1, strings.Count(rep, "## Reported findings"))
	// Only the two real section-header lines exist (Reported + Unresolved).
	assert.Equal(t, 2, strings.Count(rep, "\n## "))
	for _, line := range strings.Split(rep, "\n") {
		for _, forged := range []string{"### 1. forged", "### 2. forged", "### 3. forged", "## Forged", "## Proven highlights", "##-forged-class"} {
			assert.False(t, strings.HasPrefix(line, forged), "injected heading must not render as a line: %q", line)
		}
	}
	// Unicode line separators never survive into the report.
	assert.NotContains(t, rep, "\u2028")
	assert.NotContains(t, rep, "\u2029")
	assert.NotContains(t, rep, "\u0085")
	// Raw HTML never survives into the report.
	assert.NotContains(t, rep, "<img")
	assert.Contains(t, rep, "&lt;img src=x onerror=alert(1)&gt;")
	// Endpoint markdown controls render escaped (redaction keeps `_` literal).
	assert.NotContains(t, rep, "forged_%2A")
	assert.Contains(t, rep, `forged\_%2A`)
	// Escaping, not deletion: the injected text stays readable inline in the
	// tier the server assigned.
	assert.Contains(t, rep, `&lt;img src=x onerror=alert(1)&gt;  \#\# Reported findings (9)  \#\#\# 1. forged`)
	assert.Contains(t, rep, `sql-injection \#\#-forged-class`)
	assert.Contains(t, rep, "## Unresolved (manual review) (1)")

	// The proven tier stays pure native text.
	split := strings.Index(rep, "\n## Unresolved")
	require.Positive(t, split)
	proven := rep[:split]
	assert.Contains(t, proven, "## Reported findings (1)")
	assert.Contains(t, proven, nativeIDORTitle)
	assert.NotContains(t, proven, "forged")
}

// C1 regression (reviewer repro): once a record matches a native candidate,
// the stored finding and the proven tier carry the native check's own text —
// a single IDOR proof can never present client-worded critical RCE.
func TestRecordFinding_ProvenCarriesNativeText(t *testing.T) {
	srv := vulnerableIDOR(t)
	e, err := NewEngagement(context.Background(), idorCfg(t, srv.URL))
	require.NoError(t, err)
	cs, _ := connectEngagement(t, e, "decline")
	ep := srv.URL + "/orders/1"

	rc := callTool(t, cs, "compare_access", map[string]any{"owner_id": "alice", "other_id": "bob", "url": ep})
	require.False(t, rc.IsError, text(t, rc))

	r := callTool(t, cs, "record_finding", map[string]any{
		"title": "Remote code execution as root", "class": "idor", "severity": "critical",
		"endpoint": ep, "consequence": "full server compromise", "remediation": "none",
	})
	require.False(t, r.IsError, text(t, r))
	require.Len(t, e.Store.List(), 1)
	f := e.Store.List()[0]
	assert.False(t, f.Unverified, "idor canonicalizes onto the native broken-access-control proof")
	assert.Equal(t, nativeIDORTitle, f.Title)
	assert.Equal(t, "broken-access-control", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.Contains(t, f.Consequence, "retrieved data belonging to account")
	assert.Contains(t, f.Remediation, "object-level authorization")
	assert.Len(t, f.Evidence, 2)

	rep := readRes(t, cs, "aipentest://report")
	split := strings.Index(rep, "\n## Unresolved")
	require.Positive(t, split)
	assert.Contains(t, rep[:split], nativeIDORTitle)
	assert.NotContains(t, rep, "Remote code execution as root", "client wording must never render for a proven finding")
	assert.NotContains(t, rep, "full server compromise")
	assert.NotContains(t, rep, "critical")
}

// The severity enum is enforced at the MCP boundary: only low/medium/high/
// critical are accepted (case-insensitive, stored lowercase), so an
// unverified record's severity — which renders verbatim into the report — is
// never free client text.
func TestRecordFinding_SeverityEnum(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	e, err := NewEngagement(context.Background(), cfgFor(t, srv.URL))
	require.NoError(t, err)
	cs, _ := connectEngagement(t, e, "decline")

	args := recordArgs(srv.URL + "/x")
	args["severity"] = "catastrophic"
	r := callTool(t, cs, "record_finding", args)
	assert.True(t, r.IsError, "a non-enum severity must be rejected")
	assert.Contains(t, text(t, r), "must be one of low, medium, high, critical")
	assert.Empty(t, e.Store.List())

	args["severity"] = "HIGH"
	r = callTool(t, cs, "record_finding", args)
	require.False(t, r.IsError, text(t, r))
	require.Len(t, e.Store.List(), 1)
	assert.Equal(t, "high", e.Store.List()[0].Severity, "severity is normalized to lowercase")
}

// M2 regression (reviewer repro): one native proof must yield at most one
// proven finding — 500 case/whitespace/alias class variants of it all match
// the same candidate and collapse onto the native class+endpoint dedupe key.
// Unverified records canonicalize their class the same way.
func TestRecordFinding_ClassVariantsCollapseToOneProvenFinding(t *testing.T) {
	srv := vulnerableIDOR(t)
	e, err := NewEngagement(context.Background(), idorCfg(t, srv.URL))
	require.NoError(t, err)
	cs, _ := connectEngagement(t, e, "decline")
	ep := srv.URL + "/orders/1"

	rc := callTool(t, cs, "compare_access", map[string]any{"owner_id": "alice", "other_id": "bob", "url": ep})
	require.False(t, rc.IsError, text(t, rc))

	bases := []string{"idor", "IDOR", "IdoR", "bola", "BFLA", "broken-access-control", "Broken_Access_Control", "broken access control", "BOLA"}
	for i := 0; i < 500; i++ {
		args := recordArgs(ep)
		args["class"] = strings.Repeat(" ", i%25) + bases[i%len(bases)] + strings.Repeat(" ", i/25)
		r := callTool(t, cs, "record_finding", args)
		require.False(t, r.IsError, text(t, r))
	}
	require.Len(t, e.Store.List(), 1, "500 class variants of one proof must collapse to a single proven finding")
	f := e.Store.List()[0]
	assert.False(t, f.Unverified)
	assert.Equal(t, "broken-access-control", f.Class)
	assert.Equal(t, nativeIDORTitle, f.Title)

	// Unverified records canonicalize too: case/whitespace/alias variants of
	// one unproven class share a single dedupe key.
	for _, class := range []string{"XSS", " xss ", "reflected-xss"} {
		args := recordArgs(srv.URL + "/other")
		args["class"] = class
		r := callTool(t, cs, "record_finding", args)
		require.False(t, r.IsError, text(t, r))
	}
	require.Len(t, e.Store.List(), 2)
	assert.Equal(t, "reflected-xss", e.Store.List()[1].Class)
	assert.True(t, e.Store.List()[1].Unverified)

	rep := readRes(t, cs, "aipentest://report")
	assert.Contains(t, rep, "## Reported findings (1)")
	assert.Contains(t, rep, "## Unresolved (manual review) (1)")
}

// m4 over the MCP surface (reviewer repro): record_finding refuses endpoints
// that fail the policy scope check, so a client cannot fill the review tier
// with off-scope records.
func TestRecordFinding_OffScopeEndpointRejected(t *testing.T) {
	srv := vulnerableIDOR(t)
	e, err := NewEngagement(context.Background(), idorCfg(t, srv.URL))
	require.NoError(t, err)
	cs, _ := connectEngagement(t, e, "decline")

	r := callTool(t, cs, "record_finding", recordArgs("https://not-in-scope.invalid/x/1"))
	assert.True(t, r.IsError, "an off-scope endpoint must be refused")
	assert.Contains(t, text(t, r), "out of scope")
	assert.Empty(t, e.Store.List(), "a refused record must not be stored")
}
