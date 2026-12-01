package checks

import (
	"reflect"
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
