package checks

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/policy"
)

// TestRunUnauthExposure_EndToEnd drives the deterministic exposure check through
// a real httpengine against a fixture that models the two outcomes that matter:
// a privileged endpoint that leaks config to an unauthenticated client (the
// /rest/admin/application-configuration shape) must yield a finding, and a
// privileged endpoint that correctly rejects the anonymous request with 401 must
// yield none.
func TestRunUnauthExposure_EndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/admin/application-configuration":
			// Exposed: returns config data with no auth check.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"config":{"application":{"name":"demo"},"ctf":{"showFlagsInNotifications":true}}}`))
		case "/rest/admin/secure":
			// Correctly protected: anonymous request is rejected.
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 1000)
	ctx := context.Background()

	// Exposed privileged endpoint -> a missing-authentication finding.
	f, err := RunUnauthExposure(ctx, eng, srv.URL+"/rest/admin/application-configuration")
	if err != nil {
		t.Fatalf("unexpected error on exposed endpoint: %v", err)
	}
	if f == nil {
		t.Fatal("expected a finding for the exposed admin-config endpoint, got nil")
	}
	if f.Class != "missing-authentication" {
		t.Errorf("finding class = %q, want missing-authentication", f.Class)
	}

	// Properly protected privileged endpoint -> no finding.
	f2, err := RunUnauthExposure(ctx, eng, srv.URL+"/rest/admin/secure")
	if err != nil {
		t.Fatalf("unexpected error on protected endpoint: %v", err)
	}
	if f2 != nil {
		t.Errorf("expected no finding for the 401 endpoint, got %+v", f2)
	}
}

// TestRunUnauthExposure_CatchAllHostSuppressed: a catch-all host answering 200
// with the same custom HTML for EVERY path — non-standard mount id, no login or
// not-found wording, echoing the requested path — must yield ZERO
// missing-authentication findings: the 2xx "data" on a sensitive path is the
// catch-all body, not exposed data. Pre-fix, every seeded sensitive path on
// such a host produced a false High.
func TestRunUnauthExposure_CatchAllHostSuppressed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body><div id="site-main"><h1>Acme Portal</h1><p>requested: %s</p></div></body></html>`, r.URL.Path)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 1000)

	for _, p := range []string{"/rest/admin/application-configuration", "/metrics", "/actuator/env"} {
		f, err := RunUnauthExposure(context.Background(), eng, srv.URL+p)
		if err != nil {
			t.Fatalf("unexpected error on %s: %v", p, err)
		}
		if f != nil {
			t.Errorf("catch-all host: expected no finding for %s, got %+v", p, f)
		}
	}
}

// TestRunUnauthExposure_GenuineExposureStillReported: a normal host (real 404
// for unknown paths) serving genuine JSON metrics at /metrics must STILL yield
// the missing-authentication finding — the soft-404 canary must not
// over-suppress, and a nested "404" counter inside the metrics body must not be
// mistaken for soft-404 wording.
func TestRunUnauthExposure_GenuineExposureStillReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"go_goroutines":42,"http_responses_total":{"200":900,"404":7}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.New(config.Scope{InScope: []string{u.Hostname()}}, config.PolicyConfig{})
	eng := httpengine.New(nil, pol, 1000)

	f, err := RunUnauthExposure(context.Background(), eng, srv.URL+"/metrics")
	if err != nil {
		t.Fatalf("unexpected error on exposed /metrics: %v", err)
	}
	if f == nil {
		t.Fatal("expected a finding for the genuinely exposed /metrics, got nil")
	}
	if f.Class != "missing-authentication" {
		t.Errorf("finding class = %q, want missing-authentication", f.Class)
	}
}
