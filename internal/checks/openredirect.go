package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
)

// CheckOpenRedirect probes the query parameter param of rawURL for an open
// redirect with a single non-destructive, GET-only probe. It injects a unique,
// OFF-SCOPE absolute marker URL (https://<nonce>.aipentest.example/) into param
// and inspects the response. Because the marker host is out of scope, the engine
// refuses to FOLLOW the redirect and instead returns the 3xx response with its
// Location header intact, so the probe never actually reaches the
// attacker-controlled destination.
//
// A hit is returned only on a clear signal (conservative by design): the
// response must be a 3xx whose Location header, parsed as a URL and resolved
// (relative / protocol-relative) against the request URL exactly as a browser
// would, has host == the marker host. A marker that appears only inside the
// query or path of an in-scope Location is NOT a hit — only the redirect
// target's host counts, so a server that reflects the value into an in-scope
// Location (which the engine follows) is never flagged.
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
	marker := "https://" + markerHost + "/"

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
		return finding.Finding{}, nil
	}
	loc := ev.Response.Headers["Location"]
	if loc == "" {
		return finding.Finding{}, nil
	}
	locURL, err := url.Parse(loc)
	if err != nil {
		return finding.Finding{}, nil // unparseable Location: no signal
	}
	// Resolve the Location against the request URL so a relative ("/path") or
	// protocol-relative ("//host/") target is interpreted exactly as a browser
	// would before its host is compared to the marker host.
	resolved := pu.ResolveReference(locURL)
	if !strings.EqualFold(resolved.Hostname(), markerHost) {
		return finding.Finding{}, nil // redirect target is not the injected host
	}

	ev.Note = appendNote(ev.Note, fmt.Sprintf(
		"the %q parameter was reflected into the Location of a %d redirect, sending the client to the injected off-scope host %s",
		param, status, markerHost))
	f := openRedirectFinding(rawURL, param, ev)
	noteAccountIdentity(&f, accountID)
	return f, nil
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
