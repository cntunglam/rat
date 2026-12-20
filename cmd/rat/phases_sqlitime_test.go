package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/checks"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/policy"
	"github.com/cntunglam/rat/internal/recon"
)

func sqlitimePolicy(host string) *policy.Engine {
	return policy.New(config.Scope{InScope: []string{host}}, config.PolicyConfig{})
}

// The blind-SQL family is proposed only when allow_destructive is on, only for
// numeric-context / id-style parameters, capped, and always mutating + proposed
// so nothing auto-approves it.
func TestSQLiTimeProposals_GatedAndCapped(t *testing.T) {
	const host = "app.example.com"
	pol := sqlitimePolicy(host)
	surface := recon.Surface{Endpoints: []string{
		"/api/orders?id=42",      // numeric value: candidate
		"/api/items?productId=7", // id-style name: candidate
		"/api/search?q=apple",    // text search: not a blind candidate
		"/api/list?page=2",       // paging number: candidate
	}}

	armed := &config.Engagement{AllowDestructive: true, Targets: []string{"http://" + host}}
	got := sqlInjectionTimeProposals(surface, armed, pol)
	require.NotEmpty(t, got)
	for _, it := range got {
		assert.Equal(t, "sql-injection-time", it.Class)
		assert.True(t, it.Mutating, "a blind probe stalls the target: it must be mutating")
		assert.Equal(t, plan.StatusProposed, it.Status)
		assert.False(t, plan.AutoApprovable(it), "the class must never be auto-approvable")
		assert.NotEqual(t, "q", it.Param, "a free-text search param is not a blind candidate")
	}

	// allow_destructive off => nothing proposed (the switch gates the class).
	assert.Empty(t, sqlInjectionTimeProposals(surface, &config.Engagement{Targets: []string{"http://" + host}}, pol))

	// Cap: many candidates still yield at most the documented limit.
	var many []string
	for i := 0; i < 40; i++ {
		many = append(many, fmt.Sprintf("/api/r%d?id=%d", i, i))
	}
	assert.LessOrEqual(t, len(sqlInjectionTimeProposals(recon.Surface{Endpoints: many}, armed, pol)), sqlInjectionTimeMaxProposals)

	// Out-of-scope endpoints are skipped.
	assert.Empty(t, sqlInjectionTimeProposals(recon.Surface{Endpoints: []string{"https://evil.example.org/a?id=1"}}, armed, pol))
}

// The defect this covers: before the proposer existed, no CLI path could ever
// create a mutating sql-injection-time item, so the oracle's gate refused on
// every call and CheckSQLiTime never sent a probe outside MCP mode. This runs the
// real execute floor over a proposed+approved item and requires a proven finding.
func TestRunExecute_TimeSQLiProvenFromCLIPath(t *testing.T) {
	var sawDelay bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query().Get("id")
		if strings.Contains(strings.ToUpper(v), "SLEEP") || strings.Contains(strings.ToUpper(v), "WAITFOR") {
			sawDelay = true
			// The oracle asks for the delay in the payload text; honour it, plus a
			// margin, so the reproduction is over the 5s+2s shipped threshold.
			time.Sleep(7100 * time.Millisecond)
		}
		_, _ = fmt.Fprint(w, `{"id":1,"name":"widget"}`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	cfg := &config.Engagement{
		AllowDestructive: true,
		Targets:          []string{srv.URL},
	}
	pol := sqlitimePolicy(u.Hostname())
	items := sqlInjectionTimeProposals(recon.Surface{Endpoints: []string{"/api/items?id=1"}}, cfg, pol)
	require.NotEmpty(t, items, "the proposer must yield an item for a numeric-context param")
	items[0].Target = srv.URL + "/api/items?id=1"
	items[0].Status = plan.StatusApproved // the operator armed it explicitly

	eng := httpengine.New(nil, pol, 100)
	store := finding.NewStore()
	runTimeSQLiChecks(context.Background(), items, eng, store, nil)
	sweepSurfaceTimeSQLi(t, store, &sawDelay)
}

// sweepSurfaceTimeSQLi asserts the time-based oracle actually ran and proved.
func sweepSurfaceTimeSQLi(t *testing.T, store *finding.Store, sawDelay *bool) {
	t.Helper()
	assert.True(t, *sawDelay, "the time-based oracle must send a delay payload through the CLI path")
	var found bool
	for _, f := range store.List() {
		if f.Class == "sql-injection-time" {
			found = true
		}
	}
	assert.True(t, found, "the blind probe must record a proven sql-injection-time finding")
}

// The stored-XSS class had a discover proposer but no execute-floor executor, so
// an approved item was silently ignored outside MCP. This runs the real floor
// over an approved item and requires the submit+refetch proof to land.
func TestRunStoredXSSChecks_ProvenFromCLIPath(t *testing.T) {
	var mu sync.Mutex
	stored := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			_ = r.ParseForm()
			mu.Lock()
			stored = r.PostForm.Get("comment")
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		default:
			mu.Lock()
			body := stored
			mu.Unlock()
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, "<html><body><ul><li>%s</li></ul></body></html>", body)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	b := &browserrecon.FakeBrowser{FormValuesByIndex: map[int]browserrecon.FormValues{
		0: {Action: "/api/comments", Method: "POST", Fields: map[string]string{"comment": "", "csrf": "tok"}},
	}}
	eng := httpengine.New(nil, sqlitimePolicy(u.Hostname()), 200)
	store := finding.NewStore()
	items := []plan.Item{{
		ID:       "sx1",
		Class:    checks.StoredXSSClass,
		Target:   srv.URL + "/comments",
		Param:    "0",
		Mutating: true,
		Status:   plan.StatusApproved,
	}}

	runStoredXSSChecks(context.Background(), items, b, eng, store, nil, recon.Surface{})

	var found bool
	for _, f := range store.List() {
		if f.Class == checks.StoredXSSClass {
			found = true
		}
	}
	assert.True(t, found, "an approved stored-XSS item must be executed by the CLI floor")
}
