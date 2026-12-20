package checks

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/oast"
)

// ClassSSRF is the active (proven) SSRF class. It is a plan read class: the
// probe is a single GET whose payload is a collaborator callback URL — the
// callback is the proof channel and the target's state is untouched.
const ClassSSRF = "ssrf"

// ssrfParamNames are the URL-ish query-parameter names an SSRF probe is aimed
// at: parameters whose value commonly feeds a server-side fetch/redirect.
var ssrfParamNames = map[string]bool{
	"url": true, "uri": true, "src": true, "redirect": true, "next": true,
	"dest": true, "host": true, "domain": true, "callback": true, "return": true,
	"image": true, "feed": true, "proxy": true, "target": true, "path": true,
}

// SSRFParamNames reports whether name is a URL-ish parameter the SSRF proposal
// miner targets. Exported for the promotion miner and tests.
func SSRFParamNames(name string) bool { return ssrfParamNames[strings.ToLower(name)] }

// ---- hard payload safety ----
//
// An OOB payload tells the target "connect HERE". The payload builders below
// are the ONLY place collaborator payloads are emitted, and they NEVER emit an
// internal/link-local/metadata address: the refusal list is hardcoded (never
// config-tunable) and walks every dot-suffix of the payload host, so neither a
// bare "169.254.169.254" nor a decorated "m1.cid.127.0.0.1" can slip through.
//
// The internal-address TIMING differential family (169.254.169.254 vs
// 10.255.255.1 latency) is deliberately NOT an active probe anywhere: that
// signal stays concern-only via the passive surfacer
// (injectionconcern.go), because a timing differential is not a deterministic
// proof and an internal-address payload would point the target at its own
// infrastructure.

// refusedPayloadRanges are the IP ranges an OOB payload host must never fall
// in: loopback, RFC1918, link-local (incl. the cloud metadata IP
// 169.254.169.254), unspecified, CGNAT/metadata-adjacent, and the IPv6
// loopback/ULA/link-local equivalents. IPv4-mapped IPv6 addresses are unmapped
// before the check, so ::ffff:10.0.0.1 is refused too.
var refusedPayloadRanges = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC1918
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC1918
	netip.MustParsePrefix("169.254.0.0/16"), // link-local incl. cloud metadata
	netip.MustParsePrefix("0.0.0.0/8"),      // "this" network
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT (incl. Alibaba metadata 100.100.100.200)
	netip.MustParsePrefix("::1/128"),        // IPv6 loopback
	netip.MustParsePrefix("fc00::/7"),       // IPv6 unique-local
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
}

// refusedPayloadHostnames are hostnames an OOB payload must never carry (any
// dot-suffix match): cloud metadata services and the loopback name.
var refusedPayloadHostnames = map[string]bool{
	"localhost":                true,
	"metadata":                 true, // AWS/Azure IMDS hostname alias
	"metadata.google.internal": true, // GCP metadata
	"metadata.goog":            true, // GCP metadata (short form)
	"instance-data":            true, // legacy AWS hostname alias
	"169.254.169.254":          true, // (also caught as an IP; kept explicit)
}

// refusedPayloadHost reports whether host (or any of its dot-suffixes) is an
// internal/link-local/metadata address that must never appear in an OOB
// payload, returning the refusal reason ("" = allowed). The suffix walk means a
// collaborator payload hostname decorating a refused address
// ("<marker>.<cid>.127.0.0.1") is refused by the same rule as the bare address.
func refusedPayloadHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "empty host"
	}
	// Strip a port without mangling an IPv6 literal: a bracketed form ([::1]:443)
	// keeps its brackets' content; a bare host with exactly one colon is host:port.
	if strings.HasPrefix(h, "[") {
		if i := strings.Index(h, "]"); i > 0 {
			h = h[1:i]
		}
	} else if strings.Count(h, ":") == 1 {
		h = h[:strings.Index(h, ":")]
	}
	if reason := refusedPayloadHostOpaque(h); reason != "" {
		return reason
	}
	for _, suffix := range hostSuffixes(h) {
		if refusedPayloadHostnames[suffix] {
			return "metadata/loopback hostname " + suffix
		}
		if ip, err := netip.ParseAddr(suffix); err == nil {
			ip = ip.Unmap()
			for _, r := range refusedPayloadRanges {
				if r.Contains(ip) {
					return "internal/link-local address " + ip.String() + " (" + r.String() + ")"
				}
			}
		}
	}
	return ""
}

// hostSuffixes returns every dot-suffix of host, longest first: for
// "a.b.127.0.0.1" it yields ["a.b.127.0.0.1", "b.127.0.0.1", "127.0.0.1", ...].
func hostSuffixes(host string) []string {
	labels := strings.Split(host, ".")
	out := make([]string, 0, len(labels))
	for i := range labels {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// oobPayload is one collaborator callback payload bound to a fresh unique
// marker, cleared by the hardcoded refusal list above.
type oobPayload struct {
	marker string // unique correlation marker (a DNS-safe random label)
	url    string // full callback URL: an HTTP interaction proves the fetch
	host   string // bare callback hostname: a DNS interaction proves the lookup
}

// newOOBPayload builds ONE collaborator callback payload. HARD SAFETY: it
// refuses (error, no payload) when any host the payload would direct the target
// to is internal/link-local/metadata — see refusedPayloadHost. Every OOB oracle
// (SSRF, command-injection, XXE) builds its payloads exclusively through here.
func newOOBPayload(col oast.Collaborator) (oobPayload, error) {
	if col == nil {
		return oobPayload{}, errors.New("no OAST collaborator configured")
	}
	marker, err := col.NewMarker()
	if err != nil {
		return oobPayload{}, fmt.Errorf("collaborator marker: %w", err)
	}
	rawURL, err := col.PayloadURL(marker)
	if err != nil {
		return oobPayload{}, fmt.Errorf("collaborator payload: %w", err)
	}
	host, err := col.CallbackHost(marker)
	if err != nil {
		return oobPayload{}, fmt.Errorf("collaborator callback host: %w", err)
	}
	for _, h := range []string{hostOf(rawURL), host} {
		if reason := refusedPayloadHost(h); reason != "" {
			return oobPayload{}, fmt.Errorf("refusing to emit an out-of-band payload: %s", reason)
		}
	}
	return oobPayload{marker: marker, url: rawURL, host: host}, nil
}

// hostOf extracts the hostname (no port) of a raw URL; an unparseable URL
// yields the raw string so the refusal check still sees it.
func hostOf(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return rawURL
}

// CheckSSRF probes the query parameter param of rawURL for server-side request
// forgery with ONE non-destructive GET probe whose payload is a uniquely
// marked OAST collaborator URL. Proof is deterministic and out-of-band: the
// collaborator records a DNS or HTTP interaction for that exact marker, which
// can only happen if the server itself fetched/resolved the injected URL. The
// returned finding is verified (Unverified=false), severity High.
//
// The payload builder NEVER emits an internal/link-local/metadata address
// (refusedPayloadHost — hardcoded, exhaustively tested); the internal-address
// timing differential stays concern-only via the passive surfacer. A wait
// window elapsing with no interaction is NO signal (zero Finding, nil error),
// never a concern-grade guess; a collaborator transport failure is an error
// (fail-closed, no finding).
//
// accountID selects the acting identity for the probe exactly as in the other
// injection oracles: empty sends it anonymously (eng.DoAnonymous); a non-empty
// id sends it as that configured account (eng.Do). An auth failure on the probe
// is returned wrapped as httpengine.ErrAuthFailed so the tool dispatch layer
// can retry as the primary account.
func CheckSSRF(ctx context.Context, eng *httpengine.Engine, col oast.Collaborator, rawURL, param, accountID string) (finding.Finding, error) {
	if param == "" {
		return finding.Finding{}, errors.New("CheckSSRF requires a non-empty param")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("parse %q: %w", rawURL, err)
	}
	p, err := newOOBPayload(col)
	if err != nil {
		return finding.Finding{}, err
	}
	q := u.Query()
	q.Set(param, p.url)
	ev, err := injectDo(ctx, eng, accountID, injectQuery(u, q))
	if err != nil {
		if errors.Is(err, httpengine.ErrAuthFailed) {
			return finding.Finding{}, fmt.Errorf("probe %s on %s failed authentication: %w", param, rawURL, err)
		}
		return finding.Finding{}, fmt.Errorf("probe %s on %s: %w", param, rawURL, err)
	}
	hit, err := col.WaitForHits(ctx, []string{p.marker})
	if err != nil {
		if errors.Is(err, oast.ErrTimeout) {
			return finding.Finding{}, nil // no interaction: no signal, never a finding
		}
		return finding.Finding{}, fmt.Errorf("collaborator wait on %s: %w", rawURL, err)
	}
	ev.Note = appendNote(ev.Note, fmt.Sprintf(
		"the collaborator recorded a %s interaction for marker %s (%s) after this probe injected the callback URL into %q — the server fetched an attacker-supplied URL out-of-band",
		hit.Type, hit.Marker, hit.Detail, param))
	f := ssrfFinding(rawURL, param, ev, hit)
	noteAccountIdentity(&f, accountID)
	return f, nil
}

func ssrfFinding(rawURL, param string, ev finding.Evidence, hit oast.Hit) finding.Finding {
	return finding.Finding{
		Title:       fmt.Sprintf("Server-side request forgery (SSRF) in parameter %q", param),
		Class:       ClassSSRF,
		Severity:    "high",
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("The %q parameter makes the server fetch an attacker-supplied URL (proven by an out-of-band %s interaction with the test collaborator), so an attacker can pivot through the server into internal networks, reach cloud metadata services and scan internal hosts that are otherwise unreachable.", param, hit.Type),
		Remediation: "Never build fetch targets from user input. Resolve destinations server-side against a fixed allow-list of hosts/schemes, deny private/link-local/metadata address ranges after DNS resolution (and pin the resolved IP used), and egress-filter server traffic.",
		Evidence:    []finding.Evidence{ev},
		Unverified:  false, // backed by the deterministic collaborator interaction
	}
}

// refusedPayloadHostOpaque reports whether host is an ADDRESS LITERAL written
// in a permissive spelling (decimal 2130706433, octal 0177.0.0.1, hex
// 0x7f000001, short forms 127.1 / 10.1, or the unspecified ::). Real resolvers
// accept those spellings, so each can denote an internal address that the
// canonical range walk would never see. A host is allowed when it is a DNS name
// with at least one non-numeric label, or a canonical address literal (whose
// ranges the caller's chain then judges); anything else is refused.
func refusedPayloadHostOpaque(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "empty host"
	}
	if strings.HasPrefix(h, "[") {
		if i := strings.Index(h, "]"); i > 0 {
			h = h[1:i]
		}
	} else if i := strings.LastIndex(h, ":"); i > 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	if h == "::" {
		return "unspecified IPv6 address"
	}
	hasNonNumeric := false
	for _, l := range strings.Split(strings.Trim(h, "."), ".") {
		if l == "" {
			continue
		}
		if !isPermissiveNumericLabel(l) {
			hasNonNumeric = true
			break
		}
	}
	if hasNonNumeric {
		return "" // a DNS name: the hostname and range walk judge it
	}
	// Every label is numeric-ish. A canonical literal is fine here — the caller
	// still walks the refused ranges — but a permissive spelling is not, because
	// it denotes an address the range walk cannot see.
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	return "address literal refused (collaborator payloads must use a canonical public IP or a DNS name)"
}

// isPermissiveNumericLabel reports whether one host label is a purely numeric
// spelling: decimal, 0x-prefixed hex, or 0-prefixed octal.
func isPermissiveNumericLabel(l string) bool {
	body := l
	if strings.HasPrefix(body, "0x") {
		body = body[2:]
		if body == "" {
			return false
		}
		for _, r := range body {
			if !strings.ContainsRune("0123456789abcdef", r) {
				return false
			}
		}
		return true
	}
	for _, r := range body {
		if r < '0' || r > '9' {
			return false
		}
	}
	return body != ""
}
