package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/policy"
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
