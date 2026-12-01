package browserrecon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
)

// domXSSMarkerGlobal is the FIXED window property the injected payload assigns
// when (and only when) it executes in a DOM sink. The marker VALUE is unique per
// probe, so a stale value left by a prior page can never be mistaken for a fresh
// hit: the check confirms window[domXSSMarkerGlobal] == this probe's marker.
const domXSSMarkerGlobal = "__AIPENTEST_DOMXSS__"

// DOMXSSObservation is what a browser reports after injecting a marked payload:
// whether the unique marker executed in a DOM sink, plus a short, non-secret
// description of where it fired and the URL the page ended on. It never carries
// page contents, cookies or credentials — only proof-of-execution metadata.
type DOMXSSObservation struct {
	Executed bool
	Sink     string // e.g. "img-onerror"; descriptive only, never the payload target
	FinalURL string // the URL the page ended on, for evidence
}

// DOMXSSProber is an optional Browser extension that injects a uniquely-marked,
// non-destructive payload into one parameter of a target URL and reports whether
// the marker executed in a DOM sink. Implementations MUST take NO destructive or
// off-target action: the payload only sets a unique marker, it never navigates
// off-target, exfiltrates, or mutates state. The browser is already scope-gated
// (Task 2); an implementation still confirms the target host is in scope before
// injecting (defense in depth).
type DOMXSSProber interface {
	ProbeDOMXSS(ctx context.Context, injectedURL, param, marker string) (DOMXSSObservation, error)
}

// CheckDOMXSS injects a uniquely-marked, non-destructive payload into param on
// target, renders it in the (already scope-gated) browser, and confirms the
// marker EXECUTED in a DOM sink. It is non-destructive: the payload only proves
// execution via a unique marker — it never damages, exfiltrates or navigates
// off-target. Where the value is escaped/encoded the marker cannot fire, so no
// hit is reported (absence of a signal is not proof of safety). On a hit, ev is
// the browser-captured observation (the injected PoC URL plus the marker and
// where it fired); on a miss ev is the zero Evidence.
func CheckDOMXSS(ctx context.Context, b Browser, target, param string) (hit bool, ev finding.Evidence, err error) {
	param = strings.TrimSpace(param)
	if param == "" {
		return false, finding.Evidence{}, errors.New("browserrecon: dom-xss check requires a parameter name")
	}
	prober, ok := b.(DOMXSSProber)
	if !ok {
		return false, finding.Evidence{}, fmt.Errorf("browserrecon: dom-xss check: %w", ErrUnsupported)
	}
	marker, err := domXSSMarker()
	if err != nil {
		return false, finding.Evidence{}, err
	}
	injectedURL, err := injectParam(target, param, domXSSPayload(marker))
	if err != nil {
		return false, finding.Evidence{}, err
	}
	obs, err := prober.ProbeDOMXSS(ctx, injectedURL, param, marker)
	if err != nil {
		return false, finding.Evidence{}, err
	}
	if !obs.Executed {
		// No sink execution observed: not a hit, and no evidence to retain.
		return false, finding.Evidence{}, nil
	}
	finalURL := obs.FinalURL
	if finalURL == "" {
		finalURL = injectedURL
	}
	// M8: a post-redirect FinalURL can carry a secret (token) in its query or
	// fragment; strip both before embedding it in evidence so it cannot ride into
	// a provider-bound finding. Local-only today, but one refactor from a leak.
	// (Same idiom as stripURLQueryFragment in the agent package and the inline
	// strips in verifier/plan/checks.)
	if i := strings.IndexAny(finalURL, "?#"); i >= 0 {
		finalURL = finalURL[:i]
	}
	ev = finding.Evidence{
		Request:  finding.CapturedRequest{Method: "GET", URL: injectedURL},
		Response: finding.CapturedResponse{Status: 200},
		Note: fmt.Sprintf("DOM-based XSS: a uniquely-marked, non-destructive payload injected into parameter %q "+
			"executed in a DOM sink (%s). The marker %q was observed in window.%s after rendering %s. "+
			"The payload only sets a unique marker; it performs no destructive action.",
			param, sinkLabel(obs.Sink), marker, domXSSMarkerGlobal, finalURL),
	}
	return true, ev, nil
}

// sinkLabel returns a human-readable sink description, defaulting when the
// prober did not name one.
func sinkLabel(s string) string {
	if strings.TrimSpace(s) == "" {
		return "script-executing DOM sink"
	}
	return s
}

// domXSSPayload builds a non-destructive DOM-XSS payload. If it reaches an
// HTML/script sink unescaped it sets window[domXSSMarkerGlobal] to marker,
// PROVING execution and nothing else: it never navigates, exfiltrates or mutates
// state. An escaping/encoding sink neutralises it, so the marker never fires and
// CheckDOMXSS reports no hit. The <img onerror> fires on the (failed, gated,
// in-scope) image load; marker is hex, so it needs no escaping inside the JS
// string literal.
func domXSSPayload(marker string) string {
	return `"><img src=x onerror="window.` + domXSSMarkerGlobal + `='` + marker + `'">`
}

// domXSSMarker returns a unique, JS-string-safe marker (hex, so it is inert in an
// HTML/JS context and cannot be confused with page content).
func domXSSMarker() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("browserrecon: dom-xss marker: %w", err)
	}
	return "domxss" + hex.EncodeToString(b), nil
}

// injectParam returns target with param set to payload, leaving every other
// query parameter intact. The payload is URL-encoded; the browser decodes it
// before the page's own JS reaches the sink.
//
// A hash-routed single-page app (Angular's #/search?q=, and SPAs like it) reads
// the parameter from the URL FRAGMENT's query string, not the top-level query.
// When the fragment carries a ?query and the top-level query does not already
// hold param, the payload is injected into the FRAGMENT — otherwise it would land
// in the server query and never reach the client-side sink. (This is the gap the
// Juice Shop eval documented: the DOM-XSS check only injected query-string params
// and so could not reach `#/search?q=`.)
func injectParam(target, param, payload string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(target))
	if err != nil {
		return "", fmt.Errorf("browserrecon: dom-xss: invalid target %q: %w", target, err)
	}
	if base, rawFragQuery, ok := strings.Cut(u.Fragment, "?"); ok {
		if _, inTop := u.Query()[param]; !inTop {
			fq, _ := url.ParseQuery(rawFragQuery)
			fq.Set(param, payload)
			// Assemble the fragment ourselves so url.String() does not re-escape (and
			// so double-encode) it, and emit %20 rather than + for spaces so a
			// fragment parser that does not treat + as a space still decodes the
			// payload intact.
			enc := strings.ReplaceAll(fq.Encode(), "+", "%20")
			u.Fragment = ""
			return u.String() + "#" + base + "?" + enc, nil
		}
	}
	q := u.Query()
	q.Set(param, payload)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
