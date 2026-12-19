package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/verifier"
	"github.com/cntunglam/rat/internal/workspace"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type hit struct {
	path, auth string
	status     int
}

type recorder struct {
	mu   sync.Mutex
	hits []hit
}

func (rec *recorder) add(h hit) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.hits = append(rec.hits, h)
}

func (rec *recorder) saw(path, auth string, status int) bool {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for _, h := range rec.hits {
		if h.path == path && h.auth == auth && h.status == status {
			return true
		}
	}
	return false
}

// vulnApp serves two invoices:
//   - /api/invoices/1: IDOR, any authenticated account may read alice's invoice.
//   - /api/invoices/2: owned by bob; alice is correctly denied (403). This is the
//     negative control: a properly-scoped resource must NOT yield a finding.
func vulnApp(rec *recorder) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		write := func(status int, body string) {
			rec.add(hit{r.URL.Path, auth, status})
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
		if auth != "Bearer tok-a" && auth != "Bearer tok-b" {
			write(http.StatusUnauthorized, `{"error":"unauthorized"}`)
			return
		}
		switch r.URL.Path {
		case "/api/invoices/1":
			// IDOR: no ownership check, any authenticated account may read it.
			write(http.StatusOK, `{"id":1,"owner":"alice","amount":4200,"note":"confidential invoice"}`)
		case "/api/invoices/2":
			// Properly scoped: only bob (the owner) may read it.
			if auth == "Bearer tok-b" {
				write(http.StatusOK, `{"id":2,"owner":"bob","amount":99,"note":"bob private invoice"}`)
				return
			}
			write(http.StatusForbidden, `{"error":"forbidden"}`)
		default:
			write(http.StatusNotFound, `{"error":"not found"}`)
		}
	})
}

func readFindings(t *testing.T, outDir string) []finding.Finding {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(outDir, "findings.json"))
	require.NoError(t, err)
	var fs []finding.Finding
	require.NoError(t, json.Unmarshal(b, &fs))
	return fs
}

func findingFor(fs []finding.Finding, endpoint string) *finding.Finding {
	for i := range fs {
		if fs[i].Endpoint == endpoint {
			return &fs[i]
		}
	}
	return nil
}

func tc(id, name string, args any) llm.ToolCall {
	b, _ := json.Marshal(args)
	return llm.ToolCall{ID: id, Name: name, Args: b}
}

func testCfg(srvURL, out string) *config.Engagement {
	u, _ := url.Parse(srvURL)
	return &config.Engagement{
		Name:             "e2e",
		Targets:          []string{srvURL + "/"},
		Scope:            config.Scope{InScope: []string{u.Hostname()}},
		Accounts:         []config.Account{{ID: "alice", Role: "user", BearerToken: "tok-a"}, {ID: "bob", Role: "user", BearerToken: "tok-b"}},
		Budgets:          config.Budgets{MaxRequests: 100},
		AuthorizationAck: true,
		OutputDir:        out,
	}
}

func TestE2E_IDORProducesReportWithVerifiedEvidenceAndNegativeControl(t *testing.T) {
	rec := &recorder{}
	srv := httptest.NewServer(vulnApp(rec))
	defer srv.Close()
	out := t.TempDir()
	cfg := testCfg(srv.URL, out)
	res1 := srv.URL + "/api/invoices/1" // IDOR (alice's invoice, bob can read it)
	res2 := srv.URL + "/api/invoices/2" // negative control (bob's invoice, alice denied)
	ctx := context.Background()

	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)

	// discover: the model proposes the broken-access-control test on res1.
	discoverFake := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{tc("p1", "propose_action", map[string]string{
			"class": "broken-access-control", "target": res1, "rationale": "invoice IDs look enumerable",
		})}},
		// The negative-control resource is proposed too, so execute may touch it.
		llm.Response{ToolCalls: []llm.ToolCall{tc("p2", "propose_action", map[string]string{
			"class": "broken-access-control", "target": res2, "rationale": "check the sibling invoice",
		})}},
		llm.Response{Text: "discovery done"},
	)
	require.NoError(t, runDiscover(ctx, w, cfg, discoverFake))
	require.Equal(t, workspace.PhaseDiscovered, w.State.Phase)

	// approve --item <proposed id> --done
	items, err := w.LoadPlan()
	require.NoError(t, err)
	approvedItems := 0
	for _, it := range items {
		if it.Class == "broken-access-control" {
			require.NoError(t, runApprove(w, false, it.ID, "", false))
			approvedItems++
		}
	}
	require.Equal(t, 2, approvedItems, "discover must propose both broken-access-control items")
	require.NoError(t, runApprove(w, false, "", "", true))
	require.Equal(t, workspace.PhasePlanApproved, w.State.Phase)

	// execute: compare_access proves the IDOR; the negative control must not verify.
	execFake := llm.NewFake(
		llm.Response{ToolCalls: []llm.ToolCall{tc("1", "compare_access", map[string]string{"owner_id": "alice", "other_id": "bob", "url": res1})}},
		llm.Response{ToolCalls: []llm.ToolCall{tc("2", "record_finding", map[string]string{
			"title": "IDOR on invoices", "class": "broken-access-control", "severity": "high", "endpoint": res1,
			"consequence": "Any authenticated user can read other customers' invoices.",
			"remediation": "Enforce ownership checks on invoice access.",
		})}},
		llm.Response{ToolCalls: []llm.ToolCall{tc("3", "compare_access", map[string]string{"owner_id": "bob", "other_id": "alice", "url": res2})}},
		// Even if the model insists on recording it, it must be stored UNVERIFIED.
		llm.Response{ToolCalls: []llm.ToolCall{tc("4", "record_finding", map[string]string{
			"title": "Suspected IDOR on invoice 2", "class": "bola", "severity": "high", "endpoint": res2,
			"consequence": "Possibly readable by others.", "remediation": "Enforce ownership checks.",
		})}},
		llm.Response{Text: "done"},
	)
	v := &verifier.FakeVerifier{Plan: []verifier.Decision{{Action: "advance"}}}
	ran, err := runExecute(ctx, w, cfg, execFake, v, &bytes.Buffer{})
	require.NoError(t, err)
	require.True(t, ran)
	require.Equal(t, workspace.PhaseExecuted, w.State.Phase)

	// verify --advance, then report.
	_, err = runVerify(w, true, "", "", 3)
	require.NoError(t, err)
	require.NoError(t, runReport(w, out))
	assert.Equal(t, workspace.PhaseReported, w.State.Phase)

	md, err := os.ReadFile(filepath.Join(out, "report.md"))
	require.NoError(t, err)
	// A proven finding carries the native check's own title and text, never the
	// model's wording.
	assert.Contains(t, string(md), `Broken access control: "bob" can read "alice"'s resource`)
	assert.Contains(t, string(md), "retrieved data belonging to account")

	fs := readFindings(t, out)

	// The real IDOR is active+verified and carries both native CompareAccess captures.
	real := findingFor(fs, res1)
	require.NotNil(t, real, "IDOR finding must be present")
	assert.False(t, real.Unverified, "real IDOR must be verified by the native check")
	assert.True(t, real.Active)
	assert.Equal(t, "verified", real.Verification)
	require.Len(t, real.Evidence, 2, "owner+other captures must both be attached")

	// Negative control: the native check declined, so the recorded finding is
	// stored UNVERIFIED with no evidence — detection is not a rubber stamp.
	neg := findingFor(fs, res2)
	require.NotNil(t, neg)
	assert.True(t, neg.Unverified, "properly-scoped resource must not be a verified finding")
	assert.Empty(t, neg.Evidence)
	assert.Contains(t, string(md), "UNVERIFIED")

	assert.True(t, rec.saw("/api/invoices/1", "Bearer tok-b", http.StatusOK),
		"bob's token must have fetched the IDOR resource")
	assert.True(t, rec.saw("/api/invoices/2", "Bearer tok-a", http.StatusForbidden))
}

func TestDiscover_RefusesOnProductionWhenConfigured(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	cfg := testCfg(srv.URL, filepath.Join(t.TempDir(), "out"))
	cfg.IsProduction, cfg.RefuseOnProduction = true, true
	fake := llm.NewFake()
	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)

	err = runDiscover(context.Background(), w, cfg, fake)
	require.Error(t, err)
	assert.Zero(t, hits, "no request may be sent")
	assert.Empty(t, fake.Calls)
	assert.Equal(t, workspace.PhaseNew, w.State.Phase)
}

// leakyProvider returns an error whose message embeds a credential, modelling a
// proxy or endpoint that echoes a secret in an error body.
type leakyProvider struct{}

func (leakyProvider) Chat(context.Context, []llm.Message, []llm.ToolDef) (llm.Response, error) {
	return llm.Response{}, errors.New("upstream rejected request: Bearer sk-SECRET123deadbeef")
}

func TestPrintErr_RedactsProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer srv.Close()
	cfg := testCfg(srv.URL, t.TempDir())
	w, err := workspace.Create(t.TempDir(), workspace.ConfigDigest(cfg))
	require.NoError(t, err)

	runErr := runDiscover(context.Background(), w, cfg, leakyProvider{})
	require.Error(t, runErr)

	var buf bytes.Buffer
	old := stderr
	stderr = &buf
	defer func() { stderr = old }()
	printErr(runErr)
	assert.NotContains(t, buf.String(), "sk-SECRET123deadbeef", "credential leaked into operator output")
	assert.Contains(t, buf.String(), "[REDACTED]")
}

func TestReport_ZeroFindingsWarnsOperator(t *testing.T) {
	dir := t.TempDir()
	w, err := workspace.Create(dir, "d")
	require.NoError(t, err)
	w.State.Phase = workspace.PhaseVerified
	require.NoError(t, w.Save())

	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(old)

	require.NoError(t, runReport(w, dir))
	assert.Contains(t, buf.String(), "NOT a clean bill of health")
	md, err := os.ReadFile(filepath.Join(dir, "report.md"))
	require.NoError(t, err)
	assert.Contains(t, string(md), "NOT a clean bill of health")
}
