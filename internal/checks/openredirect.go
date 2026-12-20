package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
)

// CheckOpenRedirect probes the query parameter param of rawURL for an open
// redirect with non-destructive, GET-only probes: one per payload form of a
// unique, OFF-SCOPE absolute marker URL (see openRedirectPayloads). Because the
// marker host is out of scope, the engine refuses to FOLLOW the redirect and
// instead returns the 3xx response with its Location header intact, so the probe
// never actually reaches the attacker-controlled destination.
//
// A hit is returned only on a clear signal (conservative by design): the
// response must be a 3xx whose Location header, normalized the way a browser
// would read it (browserNormalizeLocation) and then parsed and resolved
// (relative / protocol-relative) against the request URL, has host == the marker
// host. A marker that appears only inside the query or path of an in-scope
// Location is NOT a hit — only the redirect target's host counts, so a server
// that reflects the value into an in-scope Location (which the engine follows) is
// never flagged.
//
// The returned Finding's zero value (Class=="") means no hit. A non-nil error is
// an engine/transport failure, or an auth failure on the probe returned wrapped
// as httpengine.ErrAuthFailed so the tool dispatch layer can decide to retry as
// a configured account (dispatch degrades a residual auth failure back to "no
// signal").
//
// accountID selects the acting identity for the probe: empty sends it
// anonymously (eng.DoAnonymous — byte-identical to the historical anonymous-only
// behavior); a non-empty id sends it as that configured account (eng.Do). The
// oracle never picks a fallback identity and never retries across identities.
//
// GET-only by design (no body/mutating variant, unlike SSTI/SQLi/NoSQLi): an
// open redirect is a REDIRECT-PARAMETER bug — the vulnerable input is the
// ?next=/?url= style redirect-target parameter read on a GET navigation, and the
// signal is the 3xx Location. A urlencoded form BODY field is not that surface,
// so a mutating body probe adds nothing here; the GET query-parameter form is the
// check.
func CheckOpenRedirect(ctx context.Context, eng *httpengine.Engine, rawURL, param, accountID string) (finding.Finding, error) {
	if param == "" {
		return finding.Finding{}, errors.New("CheckOpenRedirect requires a non-empty param")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("parse %q: %w", rawURL, err)
	}
	markerHost, err := openRedirectMarkerHost()
	if err != nil {
		return finding.Finding{}, err
	}

	for _, marker := range openRedirectPayloads(markerHost) {
		q := u.Query()
		q.Set(param, marker)
		pu := *u
		pu.RawQuery = q.Encode()

		ev, err := injectDo(ctx, eng, accountID, httpengine.Request{Method: "GET", URL: pu.String()})
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				return finding.Finding{}, fmt.Errorf("probe %s on %s failed authentication: %w", param, rawURL, err)
			}
			return finding.Finding{}, fmt.Errorf("probe %s on %s: %w", param, rawURL, err)
		}

		// A hit requires the response itself to be a 3xx redirect. When the server
		// reflects the marker into an in-scope Location instead, the engine follows
		// it and the final response is no longer a 3xx, so this bails out first.
		status := ev.Response.Status
		if status < 300 || status >= 400 {
			continue
		}
		loc := ev.Response.Headers["Location"]
		if loc == "" {
			continue
		}
		// Resolve the Location against the request URL — normalized the way a
		// browser reads it first, so a relative ("/path"), protocol-relative
		// ("//host/") or slash/backslash-mangled target is graded as the victim's
		// browser would — and compare only the redirect target's HOST to the marker.
		if !strings.EqualFold(openRedirectTargetHost(loc, &pu), markerHost) {
			continue // redirect target is not the injected host
		}

		ev.Note = appendNote(ev.Note, fmt.Sprintf(
			"the %q parameter was reflected into the Location of a %d redirect, sending the client to the injected off-scope host %s (injected form %q, read as a browser would)",
			param, status, markerHost, marker))
		f := openRedirectFinding(rawURL, param, ev)
		noteAccountIdentity(&f, accountID)
		return f, nil
	}
	return finding.Finding{}, nil
}

// openRedirectPayloads returns the injected forms of the off-scope marker URL, in
// probe order. Each one is a redirect to markerHost in a BROWSER: together they
// cover the filter bypasses a server-side "must start with https://" or "must
// not start with //" check typically misses — the protocol-relative form and the
// two forms where WHATWG's "special authority ignore slashes" step skips the
// missing/extra or backslash-escaped slashes so the host still governs.
//
// Deliberately NOT probed (each verified against httpengine):
//   - `\/\/markerHost/` — Go's client resolves it to a SAME-HOST path, so the
//     engine follows it in scope and the 3xx Location is never observable.
//     Inferring the hit from the post-redirect URL is ambiguous with the common
//     hardened reflection `Location: "/" + value` (which a browser keeps
//     same-host), so it would risk a false positive. Proving it needs an engine
//     capability that captures the first redirect hop before following.
//   - `https:<TAB>/markerHost/` — the form a browser follows after stripping the
//     control character — makes Go's client fail to parse the Location, so the
//     engine returns a transport error with no response to grade.
//   - `https:%09/markerHost/` — observable, but WHATWG host parsing rejects %09,
//     so a browser does NOT end up on the marker host: reporting it would be a
//     false positive.
func openRedirectPayloads(markerHost string) []string {
	return []string{
		"https://" + markerHost + "/",
		"//" + markerHost + "/",
		"https:/" + markerHost + "/",
		`https:\/\/` + markerHost + "/",
	}
}

// openRedirectTargetHost returns the host a browser would land on when the
// Location value loc is resolved against the request URL req, or "" when it names
// no host (an unparseable value, or an in-scope path). It is the whole oracle:
// only the redirect target's host counts, so a marker that appears merely inside
// an in-scope Location's path or query never matches.
func openRedirectTargetHost(loc string, req *url.URL) string {
	u, err := url.Parse(browserNormalizeLocation(loc))
	if err != nil {
		return ""
	}
	return req.ResolveReference(u).Hostname()
}

// specialSchemeLoc matches a leading http/https scheme in a Location value.
var specialSchemeLoc = regexp.MustCompile(`(?i)^https?:`)

// browserNormalizeLocation rewrites a Location value into the form a browser
// resolves, so the host==marker proof grades the redirect the victim actually
// gets (WHATWG URL parsing):
//   - literal tab/CR/LF characters are removed (browsers strip them from URLs);
//   - backslashes become slashes (browsers treat \ as / for special schemes);
//   - for an http/https Location the run of slashes after "scheme:" collapses to
//     exactly two ("special authority ignore slashes"), so https:/host/ and
//     https:\/\/host/ both address host.
//
// A scheme-less Location is otherwise left alone: collapsing extra leading
// slashes there would misread the hardened `Location: "/" + value` reflection of
// a backslash payload ("/\\/\\/host/") as off-site when a browser keeps it
// same-host.
func browserNormalizeLocation(loc string) string {
	loc = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(loc)
	loc = strings.ReplaceAll(loc, `\`, "/")
	if m := specialSchemeLoc.FindString(loc); m != "" {
		rest := loc[len(m):]
		i := 0
		for i < len(rest) && rest[i] == '/' {
			i++
		}
		loc = m + "//" + rest[i:]
	}
	return loc
}

// openRedirectMarkerHost returns a unique, off-scope marker host of the form
// <nonce>.aipentest.example. The 64-bit nonce makes the host unlikely to appear
// in a page by chance, and the reserved .example TLD guarantees it is never a
// real in-scope host.
func openRedirectMarkerHost() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate open-redirect marker: %w", err)
	}
	return hex.EncodeToString(b) + ".aipentest.example", nil
}

func openRedirectFinding(rawURL, param string, ev finding.Evidence) finding.Finding {
	return finding.Finding{
		Title:       fmt.Sprintf("Open redirect in parameter %q", param),
		Class:       "open-redirect",
		Severity:    "medium",
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("The %q parameter controls the target of an HTTP redirect, so an attacker can craft a link on this trusted origin that sends victims to an arbitrary external site — enabling phishing, credential harvesting and OAuth/token theft via the trusted redirector.", param),
		Remediation: "Never build redirect targets from user input. Redirect only to a fixed allow-list of internal paths, or map an opaque key to a known destination server-side; reject absolute and protocol-relative URLs supplied by the client.",
		Evidence:    []finding.Evidence{ev},
		Unverified:  false,
	}
}
