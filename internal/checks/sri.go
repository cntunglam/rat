package checks

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/recon"
)

// SRICheckID is the finding class for a cross-origin subresource served without
// Subresource Integrity.
const SRICheckID = "missing-sri"

// subresourceHost returns the explicit, normalized host of a subresource URL,
// or "" when the URL is host-less (relative path, data:, blob:, etc.). Absolute
// (https://cdn/x) and protocol-relative (//cdn/x) URLs carry a host; a relative
// URL does not, and a host-less subresource is same-origin. Normalization —
// lowercase, strip a trailing-dot FQDN, and drop the scheme's default port — so
// the same-origin notations https://app.test:443/x and https://app.test./x do
// not read as cross-origin against a page keyed "app.test". (IDN unicode vs
// punycode is a documented residual.)
func subresourceHost(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return ""
	}
	if port := u.Port(); port != "" && !isDefaultPort(u.Scheme, port) {
		return host + ":" + port
	}
	return host
}

// isDefaultPort reports whether port is the default for scheme (so it can be
// dropped for a same-origin comparison).
func isDefaultPort(scheme, port string) bool {
	switch strings.ToLower(scheme) {
	case "https", "wss":
		return port == "443"
	case "http", "ws":
		return port == "80"
	}
	return false
}

// SRIFindings grades the subresources captured during recon: a cross-origin
// <script src> or <link rel=stylesheet href> served without a (non-empty)
// integrity attribute is a missing-sri finding. Same-origin, relative, and
// integrity-protected subresources are never findings. Deterministic and
// model-independent (Unverified=false); it issues no requests.
func SRIFindings(s recon.Surface) []finding.Finding {
	hosts := make([]string, 0, len(s.Signals))
	for host := range s.Signals {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts) // deterministic finding order across map iterations (M3)

	var out []finding.Finding
	for _, host := range hosts {
		hs := s.Signals[host]
		pageHost := strings.ToLower(host)
		for _, sub := range hs.Subresources {
			sh := subresourceHost(sub.URL)
			if sh == "" || sh == pageHost { // relative or same-origin
				continue
			}
			if sub.HasIntegrity { // already protected
				continue
			}
			out = append(out, sriFinding(host, sub))
		}
	}
	return out
}

// sriFinding builds the finding for one unprotected cross-origin subresource.
// The subresource URL is the endpoint (unique per resource; it also dedups the
// same CDN asset referenced from multiple pages under the store's class|endpoint
// key). Markup is public, so the URL carries no secret material.
func sriFinding(pageHost string, sub recon.Subresource) finding.Finding {
	return finding.Finding{
		Title:       "Cross-origin " + sub.Kind + " loaded without Subresource Integrity",
		Class:       SRICheckID,
		Severity:    "medium",
		Endpoint:    sub.URL,
		Unverified:  false,
		Consequence: "The page loads a third-party " + sub.Kind + " with no integrity hash, so a compromise of that CDN (or a man-in-the-middle on it) can serve tampered bytes that execute in this site's origin — full control over the page and its users.",
		Remediation: "Add a Subresource Integrity attribute (integrity=\"sha384-…\" plus crossorigin) pinning the expected content, or self-host the asset so it is same-origin.",
		Evidence: []finding.Evidence{{
			Note: fmt.Sprintf("page %s loads cross-origin %s %q without an integrity attribute", pageHost, sub.Kind, sub.URL),
		}},
	}
}
