package browserrecon

import (
	"net/url"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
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

// domXSSFragmentSeeds are well-known hash-routed single-page-app routes that read
// a parameter from the URL FRAGMENT and render it into the DOM — the classic
// client-side DOM-XSS sink (e.g. OWASP Juice Shop's #/search?q=). Seeding these is
// what lets the deterministic driver reach a fragment sink without the model
// having to guess the exact route and parameter. The check itself is an oracle
// (the unique marker either executes or it does not), so a seed that points at a
// NON-vulnerable route simply yields no hit — it can never produce a false
// positive.
var domXSSFragmentSeeds = []struct{ route, param string }{
	{"/search", "q"},
}

// DOMXSSTargets returns the DOM-XSS probe targets for the given in-scope base
// URLs: each base combined with every known fragment-sink seed, as a hash-routed
// URL (base + "/#/<route>?<param>="). The empty parameter value is a placeholder;
// CheckDOMXSS replaces it with the uniquely-marked payload at probe time. A base
// that does not parse as a URL is skipped, and duplicate target URLs are deduped.
func DOMXSSTargets(bases []string) []DOMXSSTarget {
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
		for _, s := range domXSSFragmentSeeds {
			u := base + "/#" + s.route + "?" + s.param + "="
			if seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, DOMXSSTarget{URL: u, Param: s.param})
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
