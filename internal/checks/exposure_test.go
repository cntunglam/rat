package checks

import (
	"reflect"
	"strings"
	"testing"
)

func TestIsSensitiveExposurePath(t *testing.T) {
	cases := []struct {
		url  string
		want bool
	}{
		// Privileged / internal surfaces: an anonymous 2xx here is an exposure.
		{"http://localhost:3000/rest/admin/application-configuration", true},
		{"http://localhost:3000/rest/admin/application-version", true},
		{"http://localhost:3000/rest/admin", true},
		{"http://localhost:3000/metrics", true},
		{"http://localhost:3000/actuator/env", true},
		{"http://localhost:3000/management/health", true},
		{"http://x/debug/vars", true},
		// Public-by-design endpoints: MUST NOT match, or we recreate the FP flood.
		{"http://localhost:3000/rest/products/search", false},
		{"http://localhost:3000/api/Feedbacks", false},
		{"http://localhost:3000/rest/user/login", false},
		{"http://localhost:3000/rest/user/whoami", false},
		{"http://localhost:3000/assets/public/images/x.png", false},
		{"http://localhost:3000/", false},
		{"::::not a url", false},
	}
	for _, c := range cases {
		if got := IsSensitiveExposurePath(c.url); got != c.want {
			t.Errorf("IsSensitiveExposurePath(%q) = %v, want %v", c.url, got, c.want)
		}
	}
}

func TestExposureTargets(t *testing.T) {
	endpoints := []string{
		"http://localhost:3000/rest/admin/application-configuration", // sensitive: kept
		"http://localhost:3000/rest/products/search",                 // public: dropped
		"http://localhost:3000/metrics",                              // sensitive: kept
		"http://localhost:3000/api/Feedbacks",                        // public: dropped
	}
	bases := []string{"http://localhost:3000"}
	got := ExposureTargets(endpoints, bases)

	// Must include the sensitive discovered endpoints and the seed paths resolved
	// against the base; must exclude the public endpoints; deduped and sorted.
	mustHave := []string{
		"http://localhost:3000/rest/admin/application-configuration",
		"http://localhost:3000/rest/admin/application-version", // from seed
		"http://localhost:3000/metrics",
		"http://localhost:3000/ftp", // from seed: open server file area
	}
	for _, m := range mustHave {
		if !contains(got, m) {
			t.Errorf("ExposureTargets missing %q; got %v", m, got)
		}
	}
	for _, bad := range []string{
		"http://localhost:3000/rest/products/search",
		"http://localhost:3000/api/Feedbacks",
	} {
		if contains(got, bad) {
			t.Errorf("ExposureTargets must not include public endpoint %q; got %v", bad, got)
		}
	}
	// No duplicates: /metrics appears both discovered and seeded, once in output.
	seen := map[string]int{}
	for _, u := range got {
		seen[u]++
	}
	for u, n := range seen {
		if n != 1 {
			t.Errorf("duplicate target %q (×%d)", u, n)
		}
	}
	// Deterministic order (sorted).
	sorted := append([]string(nil), got...)
	if !reflect.DeepEqual(got, sortedCopy(sorted)) {
		t.Errorf("ExposureTargets not sorted: %v", got)
	}
}

func TestExposureTargets_SchemelessBase(t *testing.T) {
	got := ExposureTargets(nil, []string{"localhost:3000"})
	if !contains(got, "http://localhost:3000/rest/admin/application-configuration") {
		t.Errorf("schemeless base: seed not resolved; got %v", got)
	}
}

// TestExposureTargets_RelativeEndpointsResolvedAgainstBases: recon records
// endpoints as hostless relative paths; every sensitive one is resolved
// against each base — the policy gate denies hostless URLs, so only absolute
// URLs can reach the sweep — with results deduped.
func TestExposureTargets_RelativeEndpointsResolvedAgainstBases(t *testing.T) {
	endpoints := []string{
		"/admin/config",              // recon-shaped relative sensitive endpoint
		"/admin/config",              // duplicate: deduped
		"/rest/products/search",      // public relative: dropped
		"https://other.test/metrics", // absolute: kept verbatim
	}
	bases := []string{"https://app.test", "https://app.test"} // duplicate base: deduped
	got := ExposureTargets(endpoints, bases)

	n := 0
	for _, u := range got {
		if u == "/admin/config" {
			t.Errorf("hostless relative endpoint leaked through verbatim: %v", got)
		}
		if u == "https://app.test/admin/config" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("resolved relative endpoint appears %d times, want exactly 1; got %v", n, got)
	}
	if !contains(got, "https://other.test/metrics") {
		t.Errorf("absolute endpoint must be kept verbatim; got %v", got)
	}
	if contains(got, "https://app.test/rest/products/search") {
		t.Errorf("public relative endpoint must not enter the sweep; got %v", got)
	}
}

// TestExposureTargets_RelativeWithoutBaseDropped: with no resolvable base a
// relative endpoint cannot become an absolute URL; it is dropped rather than
// emitted hostless (the policy gate denies hostless URLs anyway).
func TestExposureTargets_RelativeWithoutBaseDropped(t *testing.T) {
	got := ExposureTargets([]string{"/admin/config"}, nil)
	if len(got) != 0 {
		t.Errorf("expected no targets without a base, got %v", got)
	}
}

// TestExposureTargets_SensitivityCheckedAfterResolutionAndCaseNormalized:
// sensitivity is judged on the RESOLVED URL — dot segments cannot smuggle a
// public path into the sweep — and scheme+host are normalized to lowercase
// before the dedupe set, so "https://APP.test/admin/config" and the
// base-resolved "/admin/config" collapse to one entry.
func TestExposureTargets_SensitivityCheckedAfterResolutionAndCaseNormalized(t *testing.T) {
	endpoints := []string{
		"admin/../public",               // resolves to /public: not sensitive
		"https://APP.test/admin/config", // collapses with the relative entry below
		"/admin/config",
	}
	got := ExposureTargets(endpoints, []string{"https://app.test"})

	n := 0
	for _, u := range got {
		if u == "https://app.test/admin/config" {
			n++
		}
		if strings.Contains(u, "/public") {
			t.Errorf("dot-segment endpoint must be judged after resolution: %v", got)
		}
		if strings.Contains(u, "APP.test") {
			t.Errorf("scheme+host must be lowercased before the dedupe set: %v", got)
		}
	}
	if n != 1 {
		t.Errorf("resolved endpoint appears %d times, want exactly 1; got %v", n, got)
	}
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func sortedCopy(xs []string) []string {
	out := append([]string(nil), xs...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1] > out[j]; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}
