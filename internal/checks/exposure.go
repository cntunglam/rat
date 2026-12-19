package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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
// item: it probes target anonymously and returns a missing-authentication
// finding when a privileged endpoint serves data without credentials (401/403/
// login-redirect or non-2xx yields nil). The detection logic lives in
// CheckUnauthenticatedAccess; this driver adds the soft-404 canary guard the
// deterministic floor needs, mirroring the probeMarker pattern in
// stackcheck.go.
//
// A catch-all host answers EVERY path 2xx, so a 2xx-with-data answer on a
// sensitive path proves nothing on its own — pre-canary, every seeded path on
// such a host produced a false High. When a candidate finding is about to be
// reported, a random unlikely path on the same host is fetched: if it answers
// 2xx with a body materially similar to the candidate's seed response, the host
// is a catch-all and the candidate is suppressed. The canary only runs when a
// finding is imminent, so properly-gated hosts pay no extra request.
// ErrAuthFailed on the canary means the host gates unknown paths (not a
// catch-all) and the finding stands; any other canary error is propagated,
// exactly like probeMarker propagates its canary errors.
func RunUnauthExposure(ctx context.Context, eng *httpengine.Engine, target string) (*finding.Finding, error) {
	f, err := CheckUnauthenticatedAccess(ctx, eng, target)
	if err != nil || f == nil || len(f.Evidence) == 0 {
		return f, err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	canaryPath := "/" + hex.EncodeToString(rnd[:])
	canary, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: rootURL(target) + canaryPath})
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return f, nil // host requires auth for unknown paths: not a catch-all
		}
		return nil, fmt.Errorf("soft-404 canary for %s: %w", target, err)
	}
	if canary.Response.Status >= 200 && canary.Response.Status < 300 &&
		catchAllBody(canary.Response, f.Evidence[0].Response, canaryPath, targetPath(target)) {
		return nil, nil // catch-all host: the seed answer is the catch-all body, not data
	}
	return f, nil
}

// catchAllPathPlaceholder stands in for each request's own path when a canary
// body is compared against a seed body, so a custom soft-404 page that echoes
// the requested path still compares equal across the two requests.
const catchAllPathPlaceholder = "__rat_path__"

// catchAllBody reports whether the canary response body is materially similar
// to the seed response body: equal under the shared body-shape comparison
// (jwtforgery.go) after replacing each request's own path with a common
// placeholder. Paths of one character or less are not substituted — a lone "/"
// occurs in ordinary bodies and would mangle the comparison.
func catchAllBody(canary, seed finding.CapturedResponse, canaryPath, seedPath string) bool {
	c, s := canary, seed
	if len(canaryPath) > 1 {
		c.Body = strings.ReplaceAll(canary.Body, canaryPath, catchAllPathPlaceholder)
	}
	if len(seedPath) > 1 {
		s.Body = strings.ReplaceAll(seed.Body, seedPath, catchAllPathPlaceholder)
	}
	return bodyShapeEquivalent(c, s)
}

// targetPath returns target's URL path ("" when unparseable): the path a custom
// soft-404 page would echo back in the seed response body.
func targetPath(target string) string {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return ""
	}
	return u.Path
}
