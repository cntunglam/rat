package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/plan"
)

// StackCheck is one native, read-only tech-stack fingerprint check (Consumer 2).
// It is keyed by a stable ID, carries the vulnerability Class and Severity it
// records, and runs a single non-destructive GET-based probe through the engine
// (so scope, budget and evidence capture all apply). Run reports whether the
// probe detected the exposure and returns the raw evidence that backs it; a
// non-nil err is an engine/transport failure, never a "no signal" result.
type StackCheck struct {
	ID       string
	Class    string
	Severity string
	Run      func(ctx context.Context, eng *httpengine.Engine, target string) (hit bool, ev finding.Evidence, err error)
}

// Registry maps a CheckID to its StackCheck.
type Registry map[string]StackCheck

// Lookup returns the check registered under id.
func (r Registry) Lookup(id string) (StackCheck, bool) {
	c, ok := r[id]
	return c, ok
}

// StackRegistry holds the built-in stack checks, keyed by CheckID. Every check
// is a non-destructive GET issued through the engine.
var StackRegistry = Registry{
	"spring-actuator-env": {
		ID: "spring-actuator-env", Class: "exposed-config", Severity: "high",
		Run: probeMarker("/actuator/env", springActuatorEnvRe.MatchString,
			"GET /actuator/env returned 200 exposing the Spring Boot environment (property sources and active profiles)"),
	},
	"git-exposed": {
		ID: "git-exposed", Class: "exposed-vcs", Severity: "high",
		Run: probeMarker("/.git/config", gitConfigMatch,
			"GET /.git/config returned 200 with git-config contents; the repository metadata (and likely history) is exposed"),
	},
	"env-exposed": {
		ID: "env-exposed", Class: "exposed-secret", Severity: "critical",
		Run: probeMarker("/.env", envFileMatch,
			"GET /.env returned 200 containing KEY=value environment lines; application secrets are likely exposed"),
	},
	"django-debug": {
		ID: "django-debug", Class: "debug-exposure", Severity: "medium",
		Run: runDjangoDebug,
	},
	"php-lfi": {
		ID: "php-lfi", Class: "lfi", Severity: "high",
		Run: runPHPLFI,
	},
}

// ProposedItem builds the proposed plan.Item that authorises stack check
// checkID against target. Per Ruling D the native stack checks are read-only
// GETs, so the item is explicitly non-mutating and is therefore accepted by
// `approve --all-safe` and the default-safe model gate. The item carries the
// CheckID so its approval gates exactly this check (never another sharing the
// same class+target). Returns false for an unknown checkID.
func ProposedItem(checkID, target string) (plan.Item, bool) {
	c, ok := StackRegistry.Lookup(checkID)
	if !ok {
		return plan.Item{}, false
	}
	return plan.Item{
		ID:       plan.NewID(),
		Class:    c.Class,
		Target:   target,
		CheckID:  c.ID,
		Mutating: false,
		Status:   plan.StatusProposed,
	}, true
}

var (
	// git-config markers: BOTH the [core] section header AND the
	// repositoryformatversion key must be present together. Either alone (e.g. a
	// 200 HTML page that happens to contain "[core]") must NOT satisfy the marker.
	gitCoreRe    = regexp.MustCompile(`(?i)\[core\]`)
	gitRepoVerRe = regexp.MustCompile(`(?i)repositoryformatversion`)
	// env-file markers: a structured secrets file, not a single reflected
	// `ident=` line. See envFileMatch: ≥2 KEY=value lines, or a known secret key.
	envAssignRe         = regexp.MustCompile(`(?m)^\s*[A-Za-z_][A-Za-z0-9_]*\s*=\S`)
	envSecretKeyRe      = regexp.MustCompile(`(?im)^\s*[A-Za-z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|DATABASE_URL|DB_[A-Za-z0-9_]*|CREDENTIAL|PRIVATE)[A-Za-z0-9_]*\s*=`)
	springActuatorEnvRe = regexp.MustCompile(`(?i)"?propertySources"?|"?activeProfiles"?`)
	// Only SOUND markers of the actual Django debug error page: the full
	// explanatory sentence Django emits, and the debug page's traceback block.
	// A bare mention of "DEBUG=True" (config docs, a log viewer, an SPA shell
	// echoing the string) must NOT match — that would be a false native-verified
	// finding, the exact failure this product guards against.
	djangoDebugRe      = regexp.MustCompile(`(?i)you're seeing this error because you have[\s]+debug\s*=\s*true|<div id=['"]traceback['"]>`)
	lfiPasswdRe        = regexp.MustCompile(`(?m)^root:[^:]*:0:0:`)
	lfiCandidateParams = []string{"file", "page", "path", "template", "include", "doc"}
	lfiTraversalCanary = strings.Repeat("../", 10) + "etc/passwd"
)

// rootURL reduces target to scheme://host (dropping any path, query and
// fragment), the web root the path-based probes attach to.
// RootURL returns target reduced to the web root (scheme://host) that the
// posture and stack checks probe, so a caller can collapse several targets on one
// host to a single root. It is the exported form of rootURL.
func RootURL(target string) string { return rootURL(target) }

func rootURL(target string) string {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || u.Host == "" {
		s := strings.TrimSpace(target)
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i]
		}
		return strings.TrimRight(s, "/")
	}
	return u.Scheme + "://" + u.Host
}

// gitConfigMatch reports a .git/config body: the [core] section header AND the
// repositoryformatversion key must BOTH be present, so a 200 page that merely
// contains one token (e.g. a soft-404 HTML shell) never satisfies it.
func gitConfigMatch(body string) bool {
	return gitCoreRe.MatchString(body) && gitRepoVerRe.MatchString(body)
}

// envFileMatch reports a real .env secrets file. It requires structure — at
// least two KEY=value assignment lines, OR a single assignment to a known
// secret-ish key — so that a lone reflected `ident=value` (e.g. an HTML
// `content="…"` attribute) never satisfies the marker.
func envFileMatch(body string) bool {
	if len(envAssignRe.FindAllString(body, 2)) >= 2 {
		return true
	}
	return envSecretKeyRe.MatchString(body)
}

// responseIsHTML reports whether the captured response declares an HTML
// Content-Type (case-insensitive header lookup). A real .env and .git/config
// are text/plain and /actuator/env is JSON; an HTML response is a SPA/soft-404
// shell whose reflected content must never back a native-verified finding.
func responseIsHTML(r finding.CapturedResponse) bool {
	for k, v := range r.Headers {
		if strings.EqualFold(k, "Content-Type") {
			return strings.Contains(strings.ToLower(v), "html")
		}
	}
	return false
}

// soft404 probes a random nonexistent path under root and reports whether the
// host answered it 200 (a catch-all / soft-404 host). It mirrors recon's
// soft-404 canary. The returned error is the engine/transport error, if any.
func soft404(ctx context.Context, eng *httpengine.Engine, root string) (bool, error) {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: root + "/" + hex.EncodeToString(rnd[:])})
	if err != nil {
		return false, err
	}
	return ev.Response.Status == 200, nil
}

// probeMarker returns a Run that GETs rootURL(target)+path and reports a hit
// when the response is 200, its Content-Type is NOT HTML, and its body
// satisfies match. Two guards keep a soft-404/SPA host from fabricating a
// (often critical) native-verified finding from reflected page content:
//
//   - a soft-404 guard — a catch-all host that answers 200 for a random
//     nonexistent path is treated as no-hit (any marker would reflect, not
//     prove exposure); and
//   - a Content-Type guard — a real .env/.git/config is text/plain and
//     /actuator/env is JSON, so an HTML 200 is rejected outright.
//
// A 401/403 (ErrAuthFailed) on the marker probe is "not exposed", not an error.
// On the canary, ErrAuthFailed means the host requires auth (not a catch-all),
// so the real probe proceeds; any other canary error is propagated.
func probeMarker(path string, match func(string) bool, note string) func(context.Context, *httpengine.Engine, string) (bool, finding.Evidence, error) {
	return func(ctx context.Context, eng *httpengine.Engine, target string) (bool, finding.Evidence, error) {
		root := rootURL(target)
		soft, err := soft404(ctx, eng, root)
		if err != nil && !errors.Is(err, httpengine.ErrAuthFailed) {
			return false, finding.Evidence{}, err
		}
		if soft {
			return false, finding.Evidence{}, nil
		}
		ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: root + path})
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				return false, ev, nil
			}
			return false, ev, err
		}
		if ev.Response.Status == 200 && !responseIsHTML(ev.Response) && match(ev.Response.Body) {
			ev.Note = appendNote(ev.Note, note)
			return true, ev, nil
		}
		return false, ev, nil
	}
}

// runDjangoDebug requests a path that does not exist so a DEBUG=True Django
// instance answers with its debug error page, and detects that page's distinctive
// markers. The probe is a plain GET and mutates nothing.
//
// Two guards keep this from recording a false native-verified finding: the
// response must be an error-page status (404/500 — Django's debug page appears
// on an error, never a normal 200), and the body must carry a SOUND debug-page
// marker (not a mere mention of the "DEBUG=True" string).
func runDjangoDebug(ctx context.Context, eng *httpengine.Engine, target string) (bool, finding.Evidence, error) {
	// A deterministic, unlikely path so the probe is reproducible and harmless.
	ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: rootURL(target) + "/aipentest-stack-probe-nonexistent"})
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return false, ev, nil
		}
		return false, ev, err
	}
	switch ev.Response.Status {
	case 404, 500:
		// Django renders its debug page on these error statuses.
	default:
		return false, ev, nil
	}
	if djangoDebugRe.MatchString(ev.Response.Body) {
		ev.Note = appendNote(ev.Note, "the error page exposes a Django DEBUG=True traceback (stack frames, settings and source context leak to clients)")
		return true, ev, nil
	}
	return false, ev, nil
}

// runPHPLFI probes a query parameter with a non-destructive path-traversal
// canary (reading /etc/passwd) and reports a hit when the response contains the
// passwd signature. It injects into each existing query parameter of target, or,
// when target has none, tries a small set of common LFI parameter names.
func runPHPLFI(ctx context.Context, eng *httpengine.Engine, target string) (bool, finding.Evidence, error) {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil || u.Host == "" {
		return false, finding.Evidence{}, nil
	}

	var params []string
	q := u.Query()
	for k := range q {
		params = append(params, k)
	}
	if len(params) == 0 {
		params = lfiCandidateParams
	}

	base := *u
	var last finding.Evidence
	for _, p := range params {
		pq := base.Query()
		pq.Set(p, lfiTraversalCanary)
		probe := base
		probe.RawQuery = pq.Encode()
		ev, err := eng.DoAnonymous(ctx, httpengine.Request{Method: "GET", URL: probe.String()})
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				continue
			}
			return false, ev, err
		}
		last = ev
		if lfiPasswdRe.MatchString(ev.Response.Body) {
			ev.Note = appendNote(ev.Note, "a path-traversal value in parameter "+p+" caused /etc/passwd to be read back, confirming local file inclusion")
			return true, ev, nil
		}
	}
	return false, last, nil
}
