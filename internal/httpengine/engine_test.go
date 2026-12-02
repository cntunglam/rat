package httpengine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lamcao/aipentest/internal/audit"
	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func polFor(t *testing.T, inScope ...string) *policy.Engine {
	t.Helper()
	return policy.New(config.Scope{InScope: inScope}, config.PolicyConfig{})
}

func hostOf(t *testing.T, raw string) string {
	u, err := url.Parse(raw)
	require.NoError(t, err)
	return u.Hostname()
}

func TestDo_CapturesRequestAndResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "yes")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()
	e := New([]config.Account{{ID: "a"}}, polFor(t, hostOf(t, srv.URL)), 10)
	ev, err := e.Do(context.Background(), "a", Request{Method: "POST", URL: srv.URL + "/x", Headers: map[string]string{"X-Req": "1"}, Body: "payload"})
	require.NoError(t, err)
	assert.Equal(t, "POST", ev.Request.Method)
	assert.Equal(t, srv.URL+"/x", ev.Request.URL)
	assert.Equal(t, "1", ev.Request.Headers["X-Req"])
	assert.Equal(t, "payload", ev.Request.Body)
	assert.Equal(t, 200, ev.Response.Status)
	assert.Equal(t, "hello", ev.Response.Body)
	assert.Equal(t, "yes", ev.Response.Headers["X-Test"])
}

func TestDo_AppliesAccountBearerToken(t *testing.T) {
	var gotAuth, gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if c, err := r.Cookie("sid"); err == nil {
			gotCookie = c.Value
		}
	}))
	defer srv.Close()
	e := New([]config.Account{{ID: "a", BearerToken: "tok", Cookies: map[string]string{"sid": "abc"}}}, polFor(t, hostOf(t, srv.URL)), 10)
	ev, err := e.Do(context.Background(), "a", Request{Method: "GET", URL: srv.URL})
	require.NoError(t, err)
	assert.Equal(t, "Bearer tok", gotAuth)
	assert.Equal(t, "abc", gotCookie)
	assert.Equal(t, "Bearer tok", ev.Request.Headers["Authorization"])

	gotAuth, gotCookie = "", ""
	_, err = e.DoAnonymous(context.Background(), Request{Method: "GET", URL: srv.URL})
	require.NoError(t, err)
	assert.Empty(t, gotAuth)
	assert.Empty(t, gotCookie)

	_, err = e.Do(context.Background(), "nobody", Request{Method: "GET", URL: srv.URL})
	assert.Error(t, err)
}

func TestDo_BlocksOutOfScope(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hits, 1) }))
	defer srv.Close()
	e := New([]config.Account{{ID: "a"}}, polFor(t, "only.example.com"), 10)
	_, err := e.Do(context.Background(), "a", Request{Method: "GET", URL: srv.URL})
	assert.ErrorIs(t, err, ErrBlocked)
	_, err = e.DoAnonymous(context.Background(), Request{Method: "GET", URL: srv.URL})
	assert.ErrorIs(t, err, ErrBlocked)
	assert.EqualValues(t, 0, atomic.LoadInt32(&hits))
}

func TestDo_DoesNotFollowOffScopeRedirect(t *testing.T) {
	var offHits int32
	off := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&offHits, 1) }))
	defer off.Close()
	// Same loopback host name for both servers, so scope on path instead.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, off.URL+"/secret", http.StatusFound)
	}))
	defer srv.Close()
	// In scope: 127.0.0.1 but only path /start*; /secret is not in scope.
	pol := polFor(t, hostOf(t, srv.URL)+"/start*")
	e := New([]config.Account{{ID: "a"}}, pol, 10)
	ev, err := e.Do(context.Background(), "a", Request{Method: "GET", URL: srv.URL + "/start"})
	require.NoError(t, err)
	assert.Equal(t, 302, ev.Response.Status)
	assert.Contains(t, ev.Response.Headers["Location"], "/secret")
	assert.EqualValues(t, 0, atomic.LoadInt32(&offHits))
}

func TestDo_FollowsInScopeRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("final"))
	}))
	defer srv.Close()
	e := New(nil, polFor(t, hostOf(t, srv.URL)), 10)
	ev, err := e.DoAnonymous(context.Background(), Request{Method: "GET", URL: srv.URL + "/a"})
	require.NoError(t, err)
	assert.Equal(t, 200, ev.Response.Status)
	assert.Equal(t, "final", ev.Response.Body)
}

func TestDo_EnforcesRequestBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	e := New([]config.Account{{ID: "a"}}, polFor(t, hostOf(t, srv.URL)), 1)
	_, err := e.Do(context.Background(), "a", Request{Method: "GET", URL: srv.URL})
	require.NoError(t, err)
	_, err = e.Do(context.Background(), "a", Request{Method: "GET", URL: srv.URL})
	assert.ErrorIs(t, err, ErrBudget)
}

func TestDo_FlagsAuthFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/denied":
			w.WriteHeader(401)
		case "/forbidden":
			w.WriteHeader(403)
		case "/redir":
			http.Redirect(w, r, "/login?next=/x", http.StatusFound)
		case "/login":
			_, _ = w.Write([]byte("login page"))
		}
	}))
	defer srv.Close()
	e := New(nil, polFor(t, hostOf(t, srv.URL)), 10)
	for _, p := range []string{"/denied", "/forbidden", "/redir"} {
		ev, err := e.DoAnonymous(context.Background(), Request{Method: "GET", URL: srv.URL + p})
		assert.True(t, errors.Is(err, ErrAuthFailed), p)
		assert.NotZero(t, ev.Response.Status, "evidence still returned for %s", p)
	}
}

func TestSeedRequests_CountsAgainstMax(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	e := New([]config.Account{{ID: "a"}}, polFor(t, hostOf(t, srv.URL)), 5)
	// Pretend 4 requests were already consumed in an earlier phase.
	e.SeedRequests(4)
	// The 5th request (one past the seed) is still within the cap.
	_, err := e.DoAnonymous(context.Background(), Request{Method: "GET", URL: srv.URL})
	require.NoError(t, err)
	// The 6th exceeds the engagement-wide cap of 5.
	_, err = e.DoAnonymous(context.Background(), Request{Method: "GET", URL: srv.URL})
	assert.ErrorIs(t, err, ErrBudget)
	assert.Equal(t, 5, e.RequestsUsed())
}

func TestDo_CountsOutOfScopeBlocks(t *testing.T) {
	e := New(nil, polFor(t, "127.0.0.1"), 10)
	_, err := e.DoAnonymous(context.Background(), Request{Method: "GET", URL: "http://evil.example.com/x"})
	require.ErrorIs(t, err, ErrBlocked)
	require.Equal(t, 1, e.BlockedOutOfScope())
	require.Equal(t, 0, e.BlockedByOtherPolicy())
}

func TestEngine_TakeRequestCountsAndCaps(t *testing.T) {
	// TakeRequest increments the shared counter and reports whether the cap
	// still allowed it. It is the BudgetCounter the browser interceptor charges.
	e := New(nil, polFor(t, "app.example.com"), 3)
	require.True(t, e.TakeRequest())
	require.True(t, e.TakeRequest())
	require.True(t, e.TakeRequest())
	require.Equal(t, 3, e.RequestsUsed())
	require.False(t, e.TakeRequest(), "the 4th must be denied at the cap")
	require.Equal(t, 3, e.RequestsUsed(), "a denied take must not increment used")

	// Thread-safe: concurrent takes never exceed the cap.
	e2 := New(nil, polFor(t, "app.example.com"), 100)
	var wg sync.WaitGroup
	var granted atomic.Int64
	for i := 0; i < 250; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e2.TakeRequest() {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, int64(100), granted.Load())
	require.Equal(t, 100, e2.RequestsUsed())
}

type fakeSink struct {
	mu sync.Mutex
	ev []audit.Event
}

func (f *fakeSink) Log(e audit.Event) { f.mu.Lock(); f.ev = append(f.ev, e); f.mu.Unlock() }

func TestEngine_HTTPEventCarriesSpan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	e := New(nil, polFor(t, hostOf(t, srv.URL)), 10)
	s := &fakeSink{}
	e.SetAudit(s)
	ctx := audit.WithSpan(context.Background(), audit.Span{ID: "s1", ParentID: "p0", Phase: "execute"})
	_, err := e.DoAnonymous(ctx, Request{Method: "GET", URL: srv.URL + "/a"})
	require.NoError(t, err)
	require.Len(t, s.ev, 1)
	assert.Equal(t, "http", s.ev[0].Kind)
	assert.Equal(t, "s1", s.ev[0].SpanID)
	assert.Equal(t, "p0", s.ev[0].ParentID)
	assert.Equal(t, "execute", s.ev[0].Phase)
	assert.Equal(t, "ok", s.ev[0].Outcome)
	assert.Equal(t, "GET 200", s.ev[0].Summary)
	assert.Equal(t, 1, s.ev[0].ReqsUsed)
}

func TestEngine_NoSpanStillLogged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	e := New(nil, polFor(t, hostOf(t, srv.URL)), 10)
	s := &fakeSink{}
	e.SetAudit(s)
	_, err := e.DoAnonymous(context.Background(), Request{URL: srv.URL})
	require.NoError(t, err)
	require.Len(t, s.ev, 1)
	assert.Equal(t, "unknown", s.ev[0].Phase)
	assert.NotEmpty(t, s.ev[0].SpanID)
}

func TestEngine_HTTPEventHasNoSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	e := New([]config.Account{{ID: "a", BearerToken: "BEARERSECRET"}}, polFor(t, hostOf(t, srv.URL)), 10)
	path := filepath.Join(t.TempDir(), "audit.db")
	l, err := audit.Open(path)
	require.NoError(t, err)
	e.SetAudit(l)
	ctx := audit.WithSpan(context.Background(), audit.Span{ID: "s1", Phase: "execute"})
	_, err = e.Do(ctx, "a", Request{Method: "POST", URL: srv.URL + "/x?token=SECRET", Body: "BODYSECRET"})
	require.NoError(t, err)
	require.NoError(t, l.Close())
	evs, err := audit.Query(path, audit.Filter{})
	require.NoError(t, err)
	require.Len(t, evs, 1)
	all := fmt.Sprintf("%+v", evs[0])
	for _, bad := range []string{"SECRET", "token", "Bearer"} {
		assert.NotContains(t, all, bad)
	}
}

func TestEngine_NilAuditNoOp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	e := New(nil, polFor(t, hostOf(t, srv.URL)), 10)
	ev, err := e.DoAnonymous(context.Background(), Request{Method: "GET", URL: srv.URL})
	require.NoError(t, err)
	assert.Equal(t, 200, ev.Response.Status)
	e.SetAudit(nil)
	_, err = e.DoAnonymous(context.Background(), Request{Method: "GET", URL: srv.URL})
	require.NoError(t, err)
}

func TestEngine_BlockedRequestLogged(t *testing.T) {
	e := New(nil, polFor(t, "127.0.0.1"), 10)
	s := &fakeSink{}
	e.SetAudit(s)
	_, err := e.DoAnonymous(context.Background(), Request{Method: "GET", URL: "http://evil.example.com/x"})
	require.ErrorIs(t, err, ErrBlocked)
	require.Equal(t, 1, e.BlockedOutOfScope())
	require.Len(t, s.ev, 1)
	assert.Equal(t, "blocked", s.ev[0].Outcome)
	assert.Equal(t, "GET blocked", s.ev[0].Summary)
}

// TestEngine_RespectsContextCancellation pins the RA-cancellation fix: the engine
// must build requests with the context, so a cancelled context aborts the request
// instead of still dialing the target (the old http.NewRequest ignored ctx).
func TestEngine_RespectsContextCancellation(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	eng := New(nil, policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{}), 100)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := eng.RequestsUsed()
	_, err := eng.DoAnonymous(ctx, Request{Method: "GET", URL: srv.URL})
	require.Error(t, err, "a cancelled context must fail the request")
	assert.Zero(t, atomic.LoadInt32(&hits), "a cancelled context must not reach the server")
	assert.Equal(t, before, eng.RequestsUsed(), "a cancelled request must not consume budget")
}
