package browserrecon

import (
	"net/url"
	"sort"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/recon"
)

// DOMXSSCheckID is the CheckID carried by a deterministic DOM-XSS plan item so the
// execute-phase surface driver can recognise and run it. The item's Class stays
// "dom-xss" (the scored vulnerability class); the CheckID only routes it to the
// deterministic executor, exactly as the exposure and IDOR sweeps route on their
// own CheckIDs.
const DOMXSSCheckID = "dom-xss-sink"

// domXSSClass is the vulnerability class recorded for a DOM-XSS finding. It must
// equal the agent's domXSSClass constant so a deterministic hit and a
// model-driven hit score identically.
const domXSSClass = "dom-xss"

// DOMXSSTarget is one (page URL, parameter) the DOM-XSS driver will probe: a
// browser renders URL with a marked payload in Param and reports whether it
// executed in a DOM sink.
type DOMXSSTarget struct {
	URL   string
	Param string
}

// domXSSSeed is one (fragment route, query parameter) pair the driver probes:
// route is the hash route with its query string (e.g. "/search?q=") and param
// is the parameter inside that query whose value CheckDOMXSS replaces with the
// uniquely-marked payload.
type domXSSSeed struct{ route, param string }

// domXSSFragmentSeeds are well-known hash-routed single-page-app routes that read
// a parameter from the URL FRAGMENT and render it into the DOM — the classic
// client-side DOM-XSS sink (e.g. OWASP Juice Shop's #/search?q=). They are the
// FALLBACK ONLY: DOMXSSTargets uses them just when the crawlers discovered no
// fragment route of their own, so a fresh engagement still probes the classic
// sink instead of nothing. The check itself is an oracle (the unique marker
// either executes or it does not), so a seed that points at a NON-vulnerable
// route simply yields no hit — it can never produce a false positive.
var domXSSFragmentSeeds = []domXSSSeed{
	{"/search?q=", "q"},
}

// DOMXSSTargets returns the DOM-XSS probe targets for the given in-scope base
// URLs. The routes probed are the client-side hash routes the crawlers actually
// discovered (discovered — endpoint strings such as "/#/search?q=cat" or
// absolute URLs, each carrying a query parameter inside the fragment); the
// hardcoded domXSSFragmentSeeds are used ONLY when nothing was discovered. Each
// route is combined with every base as a hash-routed URL (base + "/#" + route).
// The probed parameter's value is a placeholder; CheckDOMXSS replaces it with
// the uniquely-marked payload at probe time, leaving the route's other observed
// parameters intact so the view still renders. A base that does not parse as a
// URL is skipped, and duplicate target URLs are deduped.
func DOMXSSTargets(bases []string, discovered ...string) []DOMXSSTarget {
	seeds := domXSSFragmentSeeds
	if found := discoveredFragmentSeeds(discovered); len(found) > 0 {
		seeds = found
	}
	var out []DOMXSSTarget
	seen := map[string]bool{}
	for _, b := range bases {
		base := strings.TrimRight(strings.TrimSpace(b), "/")
		if base == "" {
			continue
		}
		if _, err := url.Parse(base); err != nil {
			continue
		}
		for _, s := range seeds {
			u := base + "/#" + s.route
			if seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, DOMXSSTarget{URL: u, Param: s.param})
		}
	}
	return out
}

// discoveredFragmentSeeds reduces crawler output to the (route, param) pairs a
// DOM-XSS probe can drive. Only strings carrying a fragment that is a
// client-side hash route (recon.IsHashRoute) WITH at least one query parameter
// qualify — a route with no parameter has no injection point, and a plain
// server path ("/api/users?id=1") is not a fragment sink. One seed is produced
// per parameter name, with that parameter's value emptied and the route's other
// observed parameters kept, so a route observed with several values yields one
// probe each for its distinct parameters. The order is deterministic (input
// order, parameter names sorted) and duplicates are dropped.
func discoveredFragmentSeeds(items []string) []domXSSSeed {
	var out []domXSSSeed
	seen := map[domXSSSeed]bool{}
	for _, item := range items {
		i := strings.IndexByte(item, '#')
		if i < 0 {
			continue
		}
		fragment := item[i+1:]
		if !recon.IsHashRoute(fragment) {
			continue
		}
		routePath, rawQuery, _ := strings.Cut(fragment, "?")
		vals, err := url.ParseQuery(rawQuery)
		if err != nil || len(vals) == 0 {
			continue
		}
		params := make([]string, 0, len(vals))
		for p := range vals {
			if strings.TrimSpace(p) != "" {
				params = append(params, p)
			}
		}
		sort.Strings(params)
		for _, p := range params {
			probe := make(url.Values, len(vals))
			for name, vv := range vals {
				probe[name] = vv
			}
			probe[p] = []string{""}
			s := domXSSSeed{route: routePath + "?" + probe.Encode(), param: p}
			if seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// DOMXSSFinding builds the finding for a confirmed deterministic DOM-XSS hit,
// mirroring the agent's native recordDOMXSSFinding: class "dom-xss", high
// severity, native-verified (the browser observed the unique marker execute in a
// sink) and Active (produced by executing an approved plan item). ev is the
// browser-captured observation returned by CheckDOMXSS.
func DOMXSSFinding(target, param string, ev finding.Evidence) finding.Finding {
	return finding.Finding{
		Title:    "DOM-based XSS",
		Class:    domXSSClass,
		Severity: "high",
		Endpoint: target,
		Consequence: "A client-side script writes the \"" + param + "\" parameter into a DOM sink without escaping, so an " +
			"attacker-controlled value executes as script in the victim's browser (session theft, account takeover, request forgery).",
		Remediation: "Never pass untrusted input to a DOM sink (innerHTML, outerHTML, document.write, eval, or an event-handler " +
			"attribute). Encode for the exact HTML/JS context or use safe DOM APIs (textContent, setAttribute with validated " +
			"values) and enforce a strict Content-Security-Policy.",
		Evidence:   []finding.Evidence{ev},
		Unverified: false, // backed by a native browser observation of execution
		Active:     true,  // produced by executing an approved plan item
	}
}
