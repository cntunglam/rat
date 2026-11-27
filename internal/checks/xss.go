package checks

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
)

// CheckReflectedXSS probes the query parameter param of rawURL for reflected
// XSS with a single non-destructive, GET-only request. A random marker wrapped
// in HTML-significant characters (`"><marker>`) is injected; a finding is
// returned only when the response is HTML (Content-Type contains text/html, or
// is empty) and the literal, un-escaped `"><marker>` sequence appears in the
// body. Escaped reflection, non-reflection and non-HTML content types yield
// nil, nil. A baseline fetch of the original value confirms the marker is not
// already present. Engine errors are returned to the caller.
func CheckReflectedXSS(eng *httpengine.Engine, rawURL, param string) (*finding.Finding, error) {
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
		ev, err := eng.DoAnonymous(httpengine.Request{Method: "GET", URL: pu.String()})
		if err != nil {
			return ev, fmt.Errorf("probe %s on %s: %w", param, rawURL, err)
		}
		return ev, nil
	}

	base, err := send(u.Query().Get(param))
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return nil, nil // no signal on an unauthenticated baseline
		}
		return nil, err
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
	if !htmlish(ev.Response.Headers) || !strings.Contains(ev.Response.Body, payload) {
		return nil, nil
	}
	ev.Note = appendNote(ev.Note, "injected marker reflected with < > \" characters un-escaped in an HTML response")
	return &finding.Finding{
		Title:       fmt.Sprintf("Reflected XSS in parameter %q", param),
		Class:       "reflected-xss",
		Severity:    "medium",
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("Input in the %q parameter is reflected into an HTML response without escaping, so an attacker can craft a link that runs script in a victim's browser session.", param),
		Remediation: "Contextually HTML-encode all user-controlled output (or use an auto-escaping template engine), validate input, and add a restrictive Content-Security-Policy.",
		Evidence:    []finding.Evidence{ev},
	}, nil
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
