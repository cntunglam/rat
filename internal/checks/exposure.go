package checks

import (
	"context"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
)

// UnauthExposureCheckID is the CheckID carried by a deterministic
// unauthenticated-exposure plan item, so its approval gates exactly this sweep
// (mirroring the native stack-check CheckIDs).
const UnauthExposureCheckID = "unauth-exposure"

// sensitivePathRe matches a URL path that denotes a privileged / internal
// surface — an admin, actuator/management, metrics or debug endpoint. An
// endpoint under such a path that serves data without credentials is an
// exposure. The markers are specific application-surface names, never generic
// nouns, so a public data endpoint (/rest/products/search, /api/Feedbacks) does
// NOT match: that is what keeps a surface-wide unauth sweep from recreating the
// false-positive flood a blind "flag every 2xx" sweep would produce.
//
// File-exposure paths (.env, .git) are deliberately excluded: the native stack
// checks (env-exposed, git-exposed) already own those.
var sensitivePathRe = regexp.MustCompile(`(?i)(^|/)(admin|administration|actuator|management|metrics|debug|internal|application-configuration|application-version|phpinfo|server-status)(/|$)`)

// sensitiveSeedPaths are well-known privileged paths worth probing anonymously
// even when discovery did not surface them. Kept small and framework-agnostic:
// each is a path that, served to an unauthenticated client, is an exposure by
// definition. They flow through the same scope gate as discovered endpoints.
var sensitiveSeedPaths = []string{
	"/rest/admin/application-configuration",
	"/rest/admin/application-version",
	"/metrics",
	"/actuator/env",
	// An open "/ftp" file area (a served directory of server-side files — backups,
	// key stores, config dumps) is a sensitive exposure by definition: a public
	// client should never be able to browse the server's file store. A path that
	// 401/403s or does not exist yields no finding (CheckUnauthenticatedAccess only
	// fires on 2xx-with-data), so seeding it is false-positive-safe.
	"/ftp",
}

// IsSensitiveExposurePath reports whether rawURL's path denotes a privileged or
// internal surface worth probing for unauthenticated access. A parse failure, or
// a public-looking path, returns false.
func IsSensitiveExposurePath(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	return sensitivePathRe.MatchString(u.Path)
}

// ExposureTargets returns the deduped, sorted set of absolute URLs to probe for
// unauthenticated exposure: every discovered endpoint whose path is sensitive,
// plus the seed paths resolved against each base target. Discovered endpoints
// are recorded by recon as hostless relative paths ("/admin/config"); each is
// resolved against every base with ResolveReference — the same join the seeds
// use — because the scope/policy gate denies hostless URLs, so passing a
// relative endpoint through verbatim would silently drop every discovered
// privileged endpoint from the sweep. Endpoints that are already absolute
// (scheme and host) are kept verbatim. A base with no host is retried with an
// http:// scheme so a schemeless "host:port" target still resolves.
func ExposureTargets(endpoints, bases []string) []string {
	parsed := make([]*url.URL, 0, len(bases))
	for _, b := range bases {
		if base := parseBase(b); base != nil {
			parsed = append(parsed, base)
		}
	}
	set := map[string]bool{}
	for _, e := range endpoints {
		e = strings.TrimSpace(e)
		if !IsSensitiveExposurePath(e) {
			continue
		}
		ref, err := url.Parse(e)
		if err != nil {
			continue
		}
		if ref.Scheme != "" && ref.Host != "" {
			set[e] = true // already absolute: kept verbatim
			continue
		}
		for _, base := range parsed {
			set[base.ResolveReference(ref).String()] = true
		}
	}
	for _, base := range parsed {
		for _, p := range sensitiveSeedPaths {
			ref, err := url.Parse(p)
			if err != nil {
				continue
			}
			set[base.ResolveReference(ref).String()] = true
		}
	}
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// parseBase parses a target into a scheme+host URL, treating a schemeless
// "host:port" as http. Returns nil when no host can be derived.
func parseBase(raw string) *url.URL {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err == nil && u.Host != "" {
		return &url.URL{Scheme: u.Scheme, Host: u.Host}
	}
	if u2, err2 := url.Parse("http://" + s); err2 == nil && u2.Host != "" {
		return &url.URL{Scheme: "http", Host: u2.Host}
	}
	return nil
}

// RunUnauthExposure is the deterministic driver behind an unauth-exposure plan
// item: a thin wrapper over CheckUnauthenticatedAccess, which reports a
// missing-authentication finding only when a privileged endpoint serves data
// without credentials on a host that is not answering everything with the same
// body (401/403, non-2xx, login/error/soft-404 bodies and the catch-all
// sibling canary all yield nil). Detection and its guards live in exactly one
// place so the agent/MCP tool path carries the same oracle as this floor.
func RunUnauthExposure(ctx context.Context, eng *httpengine.Engine, target string) (*finding.Finding, error) {
	return CheckUnauthenticatedAccess(ctx, eng, target)
}
