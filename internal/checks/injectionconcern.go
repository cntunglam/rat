package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/recon"
)

// Concern classes. These are PASSIVE, concern-only classes BY DEFAULT: the
// surfacer never sends a payload for them, it only flags review candidates.
// Since the OAST wave an active, deterministic oracle exists for both
// (CheckCommandInjection / CheckXXE, plus CheckSSRF for the URL-ish parameter
// signals); PromotedOracleItems routes candidates to those oracles ONLY when
// the collaborator prerequisite exists, and unprovable variants keep surfacing
// as concerns exactly as before.
const (
	// ClassCommandInjection marks a command-injection review candidate.
	ClassCommandInjection = "command-injection"
	// ClassXXE marks an XML-external-entity review candidate.
	ClassXXE = "xxe"
)

// DefaultConcernFloor is the confidence floor the surfacer applies when its
// caller passes a non-positive floor. It matches config.DefaultInjectionConcernFloor.
const DefaultConcernFloor = 0.5

// Bounds that keep the single provider call and its output bounded regardless of
// how noisy the harvested surface is.
const (
	maxConcernCandidates = 40
	maxPromptEndpointLen = 256
	maxRationaleLen      = 400
	// maxPromptSignalLen caps the per-candidate signal in the prompt. The
	// content-type signal is derived from a server-controlled response header, so
	// it is length-capped like the endpoint and rationale before it reaches the model.
	maxPromptSignalLen = 120
)

// ConcernCandidate is one deterministic injection-risk signal grounded in the
// harvested surface: an endpoint (or host) that smells like command injection or
// XXE, plus the concrete Signal that triggered it. A candidate is never a
// finding on its own — it is handed to the LLM, which writes the rationale.
type ConcernCandidate struct {
	Endpoint string
	Class    string
	Signal   string
}

// cmdiParamNames are query-parameter names that commonly feed a shell/OS command.
var cmdiParamNames = map[string]bool{
	"cmd": true, "exec": true, "command": true, "ping": true, "host": true,
	"ip": true, "addr": true, "domain": true, "url": true, "dns": true,
	"file": true, "path": true, "run": true, "load": true, "query": true, "target": true,
}

// cmdiPathTokens are whole path segments whose presence suggests the endpoint
// shells out (diagnostics, network tools, converters, (im|ex)porters).
var cmdiPathTokens = map[string]bool{
	"ping": true, "exec": true, "cmd": true, "dns": true, "lookup": true,
	"convert": true, "export": true, "import": true, "traceroute": true,
}

// InjectionConcernCandidates deterministically extracts command-injection and
// XXE review candidates from the ALREADY-CAPTURED recon surface. It makes NO
// live request and sends NO payload. A clean surface yields no candidates.
//
// Candidates are keyed by (endpoint, class) with their signals merged, so an
// endpoint that trips both a param and a path token is one candidate (the store
// dedups on Class|Endpoint too). The result is sorted for deterministic output.
func InjectionConcernCandidates(surface recon.Surface) []ConcernCandidate {
	type key struct{ ep, cls string }
	byKey := map[key]*ConcernCandidate{}
	add := func(ep, cls, sig string) {
		k := key{ep, cls}
		if c, ok := byKey[k]; ok {
			if !strings.Contains(c.Signal, sig) {
				c.Signal += "; " + sig
			}
			return
		}
		byKey[k] = &ConcernCandidate{Endpoint: ep, Class: cls, Signal: sig}
	}

	for _, ep := range surface.Endpoints {
		u := parseEndpoint(ep)
		lowerPath := strings.ToLower(u.Path)
		toks := pathTokens(lowerPath)

		// command-injection: param names (sorted for deterministic signal order).
		var params []string
		for name := range u.Query() {
			if cmdiParamNames[strings.ToLower(name)] {
				params = append(params, strings.ToLower(name))
			}
		}
		sort.Strings(params)
		for _, name := range params {
			add(ep, ClassCommandInjection, "param="+name)
		}
		// command-injection: whole path tokens that smell like shelling out.
		for _, tok := range toks {
			if cmdiPathTokens[tok] {
				add(ep, ClassCommandInjection, "path-token="+tok)
			}
		}

		// XXE: endpoint shape — .xml extension, ?wsdl, or a SOAP-ish path.
		if strings.ToLower(path.Ext(u.Path)) == ".xml" {
			add(ep, ClassXXE, "ext=.xml")
		}
		for name := range u.Query() {
			if strings.EqualFold(name, "wsdl") {
				add(ep, ClassXXE, "query=wsdl")
			}
		}
		for _, tok := range toks {
			if tok == "soap" {
				add(ep, ClassXXE, "path-token=soap")
			}
		}
	}

	// XXE: a host whose captured response Content-Type is XML/SOAP (not HTML).
	for host, sig := range surface.Signals {
		if media := xmlContentTypeMedia(sig); media != "" {
			add(host, ClassXXE, "content-type="+media)
		}
	}

	out := make([]ConcernCandidate, 0, len(byKey))
	for _, c := range byKey {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].Class < out[j].Class
	})
	return out
}

// concernReply is one model triage verdict for a candidate.
type concernReply struct {
	ID         *int     `json:"id"`
	Endpoint   string   `json:"endpoint"`
	Class      string   `json:"class"`
	Confidence *float64 `json:"confidence"`
	Rationale  string   `json:"rationale"`
}

// SurfaceInjectionConcerns runs the passive surfacer: it extracts deterministic
// candidates from the surface, makes ONE bounded provider.Chat call asking for a
// rationale + confidence per candidate, and returns the surviving concerns as
// Unverified review-candidate findings. It sends NO injection payload — every
// candidate is grounded in already-captured data.
//
// A candidate the model omits, scores below the floor, scores outside [0,1], or
// gives no rationale is dropped. A concern with no candidate signal is
// impossible (the candidates ARE the signals). On a provider error OR an
// unparseable/refused reply it returns a non-nil error and NO findings — the
// caller logs a redacted warning and emits nothing.
func SurfaceInjectionConcerns(ctx context.Context, provider llm.Provider, surface recon.Surface, floor float64) ([]finding.Finding, error) {
	cands := InjectionConcernCandidates(surface)
	if len(cands) == 0 {
		return nil, nil
	}
	if floor <= 0 {
		floor = DefaultConcernFloor
	}
	if len(cands) > maxConcernCandidates {
		cands = cands[:maxConcernCandidates]
	}

	resp, err := provider.Chat(ctx, concernPrompt(cands), nil)
	if err != nil {
		return nil, fmt.Errorf("provider call: %w", err)
	}
	if resp.StopReason == llm.StopRefusal || resp.StopReason == llm.StopMaxTokens {
		return nil, fmt.Errorf("unusable reply: stop_reason=%q", resp.StopReason)
	}
	replies, err := parseConcernReplies(resp.Text)
	if err != nil {
		return nil, fmt.Errorf("parse reply: %w", err)
	}

	var out []finding.Finding
	for i, c := range cands {
		r, ok := matchConcernReply(replies, i, promptEndpoint(c.Endpoint), c.Class)
		if !ok || r.Confidence == nil {
			continue
		}
		conf := *r.Confidence
		if conf < floor || conf > 1 {
			continue
		}
		rationale := sanitizeRationale(r.Rationale)
		if rationale == "" {
			continue
		}
		out = append(out, finding.Finding{
			Title:        concernTitle(c.Class),
			Class:        c.Class,
			Severity:     "medium",
			Endpoint:     c.Endpoint,
			Unverified:   true,
			Verification: "concern",
			Evidence: []finding.Evidence{{
				Note: "signal: " + c.Signal + "; " + rationale + "; no active test performed — manually verify",
			}},
		})
	}
	return out, nil
}

// concernPrompt builds the single bounded user turn: path + param NAMES only
// (query values are stripped — they can carry attacker tokens), the class, the
// signal and an id for echo-back.
func concernPrompt(cands []ConcernCandidate) []llm.Message {
	var b strings.Builder
	b.WriteString("You are triaging PASSIVE web-security review candidates. Each is an endpoint ")
	b.WriteString("with a concrete signal suggesting a possible command-injection or XXE exposure. ")
	b.WriteString("NO active test was or will be performed — you only decide which deserve a human's ")
	b.WriteString("manual review. For each candidate worth reviewing, give a short one-sentence ")
	b.WriteString("rationale and a confidence in [0,1]; omit the rest. Reply with ONLY a JSON array ")
	b.WriteString("(no prose) of objects: ")
	b.WriteString(`{"id":<int>,"endpoint":<string>,"class":<string>,"confidence":<number>,"rationale":<string>}.`)
	b.WriteString("\n\nCandidates:\n")
	for i, c := range cands {
		fmt.Fprintf(&b, "- id %d | class %s | endpoint %s | signal %s\n", i, c.Class, promptEndpoint(c.Endpoint), capLen(c.Signal, maxPromptSignalLen))
	}
	return []llm.Message{{Role: "user", Text: b.String()}}
}

// matchConcernReply maps a reply back to candidate i: by echoed id first, then by
// endpoint (the prompt form) + class. An id match is NOT trusted blindly — when
// the reply also carries an endpoint or class, they must agree with the candidate,
// so the model cannot attach a rationale to candidate i while naming a different
// endpoint/class.
func matchConcernReply(replies []concernReply, i int, promptEp, class string) (concernReply, bool) {
	agrees := func(r concernReply) bool {
		if c := strings.TrimSpace(r.Class); c != "" && !strings.EqualFold(c, class) {
			return false
		}
		if e := strings.TrimSpace(r.Endpoint); e != "" && !strings.EqualFold(e, promptEp) {
			return false
		}
		return true
	}
	for _, r := range replies {
		if r.ID != nil && *r.ID == i && agrees(r) {
			return r, true
		}
	}
	for _, r := range replies {
		if strings.EqualFold(strings.TrimSpace(r.Endpoint), promptEp) &&
			(strings.TrimSpace(r.Class) == "" || strings.EqualFold(r.Class, class)) {
			return r, true
		}
	}
	return concernReply{}, false
}

// parseConcernReplies tolerates code fences / prose by slicing from the first
// bracket to the last, then accepts either a bare array or a {"concerns":[...]}
// wrapper. An empty array is valid (the model flagged nothing) and not an error.
func parseConcernReplies(text string) ([]concernReply, error) {
	s := extractJSON(text)
	if s == "" {
		return nil, errors.New("no json found")
	}
	var arr []concernReply
	if err := json.Unmarshal([]byte(s), &arr); err == nil {
		return arr, nil
	}
	var wrap struct {
		Concerns []concernReply `json:"concerns"`
	}
	if err := json.Unmarshal([]byte(s), &wrap); err == nil {
		return wrap.Concerns, nil
	}
	return nil, errors.New("reply is not valid concern JSON")
}

func extractJSON(s string) string {
	start := strings.IndexAny(s, "[{")
	if start < 0 {
		return ""
	}
	end := strings.LastIndexAny(s, "]}")
	if end < start {
		return ""
	}
	return s[start : end+1]
}

// promptEndpoint renders a candidate endpoint as path + sorted param NAMES (no
// values), length-capped. A host-only candidate (XXE content-type) renders as-is.
func promptEndpoint(ep string) string {
	u := parseEndpoint(ep)
	p := u.Path
	if p == "" {
		p = ep
	}
	if keys := sortedQueryNames(u); len(keys) > 0 {
		p += "?" + strings.Join(keys, "&")
	}
	if len(p) > maxPromptEndpointLen {
		p = p[:maxPromptEndpointLen]
	}
	return p
}

func sortedQueryNames(u *url.URL) []string {
	var keys []string
	for name := range u.Query() {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	return keys
}

func concernTitle(class string) string {
	switch class {
	case ClassXXE:
		return "XXE (XML external entity) review candidate"
	case ClassCommandInjection:
		return "Command injection review candidate"
	default:
		return "Injection review candidate"
	}
}

// sanitizeRationale collapses the model's (target-influenced) text to a single
// capped line so it is safe to place in the report.
func sanitizeRationale(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxRationaleLen {
		s = string(r[:maxRationaleLen])
	}
	return strings.TrimSpace(s)
}

// parseEndpoint parses an endpoint that may be an absolute URL or a bare path
// (possibly with a query string). It never returns nil.
func parseEndpoint(ep string) *url.URL {
	if u, err := url.Parse(ep); err == nil && u != nil {
		return u
	}
	return &url.URL{Path: ep}
}

// pathTokens splits a path into whole tokens on /, -, _ and . so matches are
// token-exact (so /shipping, /important and /zip do not trip ping/import/dns).
func pathTokens(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.'
	})
}

// capLen truncates s to at most n runes, for a target-influenced value going
// into the prompt.
func capLen(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// ---- concern -> oracle promotion (PR-3 OAST wave) ----

// maxPromotedPerClass caps how many plan items one promoted class contributes
// per run, mirroring the deterministic-sweep per-class cap. The endpoints are
// visited in sorted order, so which candidates make the cap is deterministic.
const maxPromotedPerClass = 20

// PromotedOracleItems routes the deterministic injection-risk candidates to
// ACTIVE oracle plan items when the wave's prerequisite exists: the OAST
// collaborator is configured (oastEnabled). It returns nil otherwise, so with
// no collaborator the same candidates keep surfacing as passive concerns only —
// SurfaceInjectionConcerns and InjectionConcernCandidates are untouched by the
// promotion and stay byte-identical.
//
// Promotion is per-family:
//   - ssrf: one item per URL-ish query parameter (ssrfParamNames) on a
//     discovered endpoint — proven out-of-band via the collaborator.
//   - command-injection: one item per shell-ish query parameter
//     (cmdiParamNames) on a discovered endpoint — proven via unique-nonce
//     collaborator callbacks or the exact-nonce echo.
//   - xxe: one MUTATING item per endpoint observed serving/accepting XML
//     (.xml extension, ?wsdl, a soap path token — content-type mining) and
//     per configured target whose captured response Content-Type is XML/SOAP.
//     Being mutating, an xxe item is never auto-approved: it runs only under
//     allow_destructive with an explicit approval.
//
// Items are proposed (StatusProposed), carry fresh IDs, and are deduped on
// (class, canonical target, param) before plan.Merge sees them.
func PromotedOracleItems(surface recon.Surface, targets []string, oastEnabled bool) []plan.Item {
	if !oastEnabled {
		return nil
	}
	bases := make([]*url.URL, 0, len(targets))
	for _, t := range targets {
		if b := parseBase(t); b != nil {
			bases = append(bases, b)
		}
	}

	var items []plan.Item
	counts := map[string]int{}
	seen := map[string]bool{}
	add := func(class, target, param, rationale string) {
		key := plan.CanonClass(class) + "\x00" + plan.CanonTarget(target) + "\x00" + param
		if seen[key] || counts[class] >= maxPromotedPerClass {
			return
		}
		seen[key] = true
		counts[class]++
		items = append(items, plan.Item{
			ID:        plan.NewID(),
			Class:     class,
			Target:    target,
			Param:     param,
			Rationale: rationale,
			Mutating:  plan.Classify(class, "GET"), // xxe stays mutating; ssrf/command-injection are read classes
			Status:    plan.StatusProposed,
		})
	}

	// Endpoint-shaped candidates, visited in sorted order for determinism.
	endpoints := append([]string(nil), surface.Endpoints...)
	sort.Strings(endpoints)
	seenAbs := map[string]bool{}
	for _, ep := range endpoints {
		u := parseEndpoint(ep)
		var absolutes []*url.URL
		if u.Scheme != "" && u.Host != "" {
			absolutes = append(absolutes, u)
		} else {
			for _, base := range bases {
				absolutes = append(absolutes, base.ResolveReference(u))
			}
		}
		for _, au := range absolutes {
			abs := au.String()
			if seenAbs[abs] {
				continue
			}
			seenAbs[abs] = true

			names := sortedQueryNames(au)
			for _, name := range names {
				if SSRFParamNames(name) {
					add(ClassSSRF, abs, name, fmt.Sprintf("URL-ish parameter %q on a discovered endpoint: server-side fetch is provable out-of-band via the configured OAST collaborator", name))
				}
				if cmdiParamNames[strings.ToLower(name)] {
					add(ClassCommandInjection, abs, name, fmt.Sprintf("parameter %q commonly feeds an OS command: provable via unique-nonce collaborator callbacks or an exact-nonce echo", name))
				}
			}
			// XXE endpoint shapes: .xml extension, ?wsdl, or a soap path token.
			if strings.ToLower(path.Ext(au.Path)) == ".xml" || au.Query().Has("wsdl") || hasPathToken(au.Path, "soap") {
				add(ClassXXE, abs, "", "endpoint observed serving/accepting XML: provable via file-entity resolution or a collaborator DTD fetch")
			}
		}
	}

	// Content-type mining: a host whose captured response Content-Type is
	// XML/SOAP promotes the configured target(s) on that host.
	hosts := make([]string, 0, len(surface.Signals))
	for host := range surface.Signals {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		media := xmlContentTypeMedia(surface.Signals[host])
		if media == "" {
			continue
		}
		for _, t := range targets {
			tu := parseEndpoint(t)
			if !strings.EqualFold(tu.Host, host) {
				continue
			}
			add(ClassXXE, t, "", fmt.Sprintf("host observed serving %s responses: XML endpoints on it are provable via file-entity resolution or a collaborator DTD fetch", media))
		}
	}
	return items
}

// hasPathToken reports whether p contains tok as a whole path token (same
// tokenization as the concern miner, so /shipping never trips soap-look-alikes).
func hasPathToken(p, tok string) bool {
	for _, t := range pathTokens(strings.ToLower(p)) {
		if t == tok {
			return true
		}
	}
	return false
}

// xmlContentTypeMedia returns the XML/SOAP media type of a host signal's
// captured Content-Type header ("" when absent, HTML — which excludes
// application/xhtml+xml — or non-XML). Shared by the concern miner and the
// promotion so both read the signal identically.
func xmlContentTypeMedia(sig recon.HostSignals) string {
	ctRaw, _ := headerValue(sig.Headers, "Content-Type")
	ct := strings.ToLower(ctRaw)
	media := strings.TrimSpace(strings.SplitN(ct, ";", 2)[0])
	if media == "" || strings.Contains(media, "html") {
		return ""
	}
	if strings.Contains(media, "xml") || strings.Contains(media, "soap") {
		return media
	}
	return ""
}
