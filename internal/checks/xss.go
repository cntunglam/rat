package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	xhtml "golang.org/x/net/html"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
)

// CheckReflectedXSS probes the query parameter param of rawURL for reflected
// XSS with a single non-destructive, GET-only request. A random marker wrapped
// in HTML-significant characters (`"><marker>`) is injected; a finding is
// returned only when the response is HTML (Content-Type contains text/html, or
// is empty) and tokenizing the body yields a start tag named after the marker
// (the injected `<marker>` became a real element). Escaped reflection, non-reflection and non-HTML content types yield
// nil, nil. A baseline fetch of the original value confirms the marker is not
// already present. Engine errors are returned to the caller.
//
// accountID selects the acting identity for every probe: empty sends them all
// anonymously (eng.DoAnonymous — byte-identical to the historical anonymous-only
// behavior); a non-empty id sends them all as that configured account (eng.Do).
// The oracle never picks a fallback identity and never retries across
// identities: the 401-retry with the primary account lives in the tool dispatch
// layer (internal/agent).
func CheckReflectedXSS(ctx context.Context, eng *httpengine.Engine, rawURL, param, accountID string) (*finding.Finding, error) {
	if param == "" {
		return nil, errors.New("CheckReflectedXSS requires a non-empty param")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", rawURL, err)
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, fmt.Errorf("generate marker: %w", err)
	}
	marker := "xss" + hex.EncodeToString(rnd[:])
	payload := `"><` + marker + `>`

	send := func(value string) (finding.Evidence, error) {
		q := u.Query()
		q.Set(param, value)
		pu := *u
		pu.RawQuery = q.Encode()
		ev, err := injectDo(ctx, eng, accountID, httpengine.Request{Method: "GET", URL: pu.String()})
		if err != nil {
			return ev, fmt.Errorf("probe %s on %s: %w", param, rawURL, err)
		}
		return ev, nil
	}

	base, err := send(u.Query().Get(param))
	if err != nil {
		return nil, err // includes a wrapped ErrAuthFailed, as in sqli.go
	}
	if strings.Contains(base.Response.Body, marker) {
		return nil, nil // impossible for a random marker; guards against echo-everything oracles
	}
	ev, err := send(payload)
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, nil
		}
		return nil, err
	}
	if !htmlish(ev.Response.Headers) || !hasMarkerStartTag(ev.Response.Body, marker) {
		return nil, nil
	}
	ev.Note = appendNote(ev.Note, "HTML tokenization of the response shows the injected <marker> became a real start tag (un-escaped reflection in element context)")
	f := &finding.Finding{
		Title:       fmt.Sprintf("Reflected XSS in parameter %q", param),
		Class:       "reflected-xss",
		Severity:    "medium",
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("Input in the %q parameter is reflected into an HTML response without escaping, so an attacker can craft a link that runs script in a victim's browser session.", param),
		Remediation: "Contextually HTML-encode all user-controlled output (or use an auto-escaping template engine), validate input, and add a restrictive Content-Security-Policy.",
		Evidence:    []finding.Evidence{ev},
	}
	noteAccountIdentity(f, accountID)
	return f, nil
}

// hasMarkerStartTag reports whether body tokenizes to a start tag whose name
// begins with marker, i.e. the injected markup became a real element. Text,
// attribute values and raw-text elements (script/style) never yield one. It is
// the shared un-escaped-reflection proof: the stored-XSS oracle (storedxss.go)
// grades the sinks it re-fetches with it too.
func hasMarkerStartTag(body, marker string) bool {
	z := xhtml.NewTokenizer(strings.NewReader(body))
	for {
		switch z.Next() {
		case xhtml.ErrorToken:
			return false
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			name, _ := z.TagName()
			if strings.HasPrefix(string(name), marker) {
				return true
			}
		}
	}
}

// htmlish reports whether the Content-Type header is HTML or absent.
func htmlish(h map[string]string) bool {
	for k, v := range h {
		if strings.EqualFold(k, "Content-Type") {
			return strings.Contains(strings.ToLower(v), "text/html")
		}
	}
	return true
}
