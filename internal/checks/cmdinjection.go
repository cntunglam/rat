package checks

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/httpengine"
	"github.com/cntunglam/rat/internal/oast"
)

// CheckCommandInjection probes the query parameter param of rawURL for OS
// command injection with non-destructive GET probes only (read class). Two
// deterministic proof families run, each payload carrying a UNIQUE nonce so a
// hit identifies exactly which variant fired:
//
//   - in-band exact-nonce echo: `<value>; echo <nonce>` shell variants
//     (; | $() backtick). Proof = the response contains the exact nonce while
//     NOT containing the injected payload literal — a server that merely echoes
//     the input reflects the literal too and is never flagged.
//   - out-of-band callback: `; | $() backtick` × curl/wget/ping-DNS variants
//     whose callback URL/host carries a unique collaborator marker (built
//     exclusively through newOOBPayload, so an internal/link-local/metadata
//     address is never emitted). Proof = the collaborator records a DNS or
//     HTTP interaction for that marker.
//
// The returned Finding's zero value (Class=="") means no hit; a wait window
// elapsing with no interaction is no signal, never a concern-grade guess. A
// collaborator transport failure is an error (fail-closed).
//
// accountID selects the acting identity exactly as in the other injection
// oracles (empty = anonymous); an auth failure on the FIRST probe is returned
// wrapped as httpengine.ErrAuthFailed for the dispatch-level primary-account
// retry, and on later probes is treated as no signal.
func CheckCommandInjection(ctx context.Context, eng *httpengine.Engine, col oast.Collaborator, rawURL, param, accountID string) (finding.Finding, error) {
	return checkCommandInjectionAt(ctx, eng, col, rawURL, param, "GET", accountID)
}

// CheckCommandInjectionBody probes a BODY form field (field) of rawURL for OS
// command injection, submitting the payloads as an application/x-www-form-
// urlencoded body with the given method. On top of the out-of-band callback
// family it runs the sleep-timing variant: two timing baselines, then
// `sleep`-payload probes whose elapsed time must exceed the baselines by
// cmdiSleepMinExcessSeconds, REPRODUCED once, before anything is reported.
//
// Because it issues non-GET requests it is destructive-capable and must only
// be called behind the allow_destructive gate with an approved mutating
// command-injection plan item.
func CheckCommandInjectionBody(ctx context.Context, eng *httpengine.Engine, col oast.Collaborator, rawURL, field, method, accountID string) (finding.Finding, error) {
	return checkCommandInjectionAt(ctx, eng, col, rawURL, field, method, accountID)
}

// cmdiSleepSeconds is the sleep the mutating timing payloads request, and
// cmdiSleepMinExcessSeconds the minimum elapsed-time excess over BOTH timing
// baselines a probe must show (and then reproduce once) to count as proof. The
// payload sleeps 2s more than the threshold demands so ordinary latency jitter
// can never reach it. Vars (not consts) only so tests can shrink them; the
// production values keep the conservative gap.
var (
	cmdiSleepSeconds          = 8
	cmdiSleepMinExcessSeconds = 6
)

// cmdiSyntax is one shell metacharacter family the payloads are built in.
type cmdiSyntax struct {
	name  string
	apply func(base, cmd string) string
}

// cmdiSyntaxes are the four shell composition variants: command separator,
// pipe, command substitution and backticks.
var cmdiSyntaxes = []cmdiSyntax{
	{"separator ;", func(base, cmd string) string { return base + "; " + cmd }},
	{"pipe |", func(base, cmd string) string { return base + " | " + cmd }},
	{"command substitution $()", func(base, cmd string) string { return base + "$(" + cmd + ")" }},
	{"backticks ``", func(base, cmd string) string { return base + "`" + cmd + "`" }},
}

func checkCommandInjectionAt(ctx context.Context, eng *httpengine.Engine, col oast.Collaborator, rawURL, param, method, accountID string) (finding.Finding, error) {
	if param == "" {
		return finding.Finding{}, errors.New("CheckCommandInjection requires a non-empty param")
	}
	if col == nil {
		return finding.Finding{}, errors.New("CheckCommandInjection requires an OAST collaborator (oast.server_url)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return finding.Finding{}, fmt.Errorf("parse %q: %w", rawURL, err)
	}
	base := ""
	if isGETLocation(method) {
		base = u.Query().Get(param)
	}

	// send issues one probe at the configured location (query param or body
	// field), mirroring the SSTI/SQLi body pattern.
	send := func(value string) (finding.Evidence, time.Duration, bool, error) {
		start := time.Now()
		var fields url.Values
		if isGETLocation(method) {
			fields = u.Query()
			fields.Set(param, value)
		} else {
			fields = url.Values{param: {value}}
		}
		ev, err := injectDo(ctx, eng, accountID, injectProbe(u, method, fields))
		elapsed := time.Since(start)
		if err != nil {
			if errors.Is(err, httpengine.ErrAuthFailed) {
				return ev, elapsed, false, nil
			}
			return ev, elapsed, false, fmt.Errorf("probe %s on %s: %w", param, rawURL, err)
		}
		return ev, elapsed, true, nil
	}
	// sendChecked adds the family's auth-failure contract: an auth failure on
	// the FIRST probe surfaces wrapped as httpengine.ErrAuthFailed so the tool
	// dispatch layer retries the whole check as the primary account; an auth
	// failure on any later probe is just "no signal from it" (ok=false).
	firstProbe := true
	sendChecked := func(value string) (finding.Evidence, time.Duration, bool, error) {
		ev, elapsed, ok, err := send(value)
		if err != nil {
			return ev, elapsed, false, err
		}
		if !ok {
			if firstProbe {
				return ev, elapsed, false, fmt.Errorf("probe %s on %s failed authentication: %w", param, rawURL, httpengine.ErrAuthFailed)
			}
			return ev, elapsed, false, nil
		}
		firstProbe = false
		return ev, elapsed, true, nil
	}

	if isGETLocation(method) {
		// Control probe FIRST: send `echo <nonce>` with NO shell metacharacters.
		// If that nonce comes back at all, the endpoint demonstrably surfaces text
		// we supply in a non-executed way (reflection, percent-encoded reflection,
		// metacharacter stripping, echo-side sanitizing), so an in-band nonce hit
		// cannot be attributed to server-side command execution. Family 1 is then
		// inconclusive and is skipped entirely.
		ctlNonce, cerr := cmdiNonce()
		if cerr != nil {
			return finding.Finding{}, cerr
		}
		ctlPayload := "echo " + ctlNonce
		ctlEv, _, ctlOK, err := sendChecked(ctlPayload)
		if err != nil {
			return finding.Finding{}, err
		}
		inBandAttributable := ctlOK && !strings.Contains(ctlEv.Response.Body, ctlNonce)
		if isGETLocation(method) && inBandAttributable {
			// Family 1 — in-band exact-nonce echo (read class, no collaborator wait).
			for _, syn := range cmdiSyntaxes {
				nonce, nerr := cmdiNonce()
				if nerr != nil {
					return finding.Finding{}, nerr
				}
				payload := syn.apply(base, "echo "+nonce)
				ev, _, ok, err := sendChecked(payload)
				if err != nil {
					return finding.Finding{}, err
				}
				if !ok {
					continue
				}
				body := ev.Response.Body
				// Proof: the exact nonce appears WITHOUT the injected payload literal
				// — a server echoing the input reflects the literal (which embeds the
				// nonce) and is never flagged.
				if strings.Contains(body, nonce) && !strings.Contains(body, payload) {
					ev.Note = appendNote(ev.Note, fmt.Sprintf(
						"the injected %s variant executed `echo %s` server-side: the response carries the exact nonce without the payload literal",
						syn.name, nonce))
					f := cmdiFinding(rawURL, param, method, "critical", ev,
						fmt.Sprintf("the %s variant produced the exact-nonce echo of %s", syn.name, nonce))
					noteAccountIdentity(&f, accountID)
					return f, nil
				}
			}
		}
	}

	// Family 2 — out-of-band callback variants: every shell syntax × every
	// callback command, each with its OWN collaborator marker. All probes are
	// sent first, then ONE wait window covers every marker.
	type oobProbe struct {
		payload  oobPayload
		desc     string
		evidence finding.Evidence
	}
	var probes []oobProbe
	var markers []string
	for _, syn := range cmdiSyntaxes {
		for _, build := range oobCommandBuilders() {
			p, perr := newOOBPayload(col)
			if perr != nil {
				return finding.Finding{}, perr
			}
			payload := syn.apply(base, build.build(p))
			ev, _, ok, err := sendChecked(payload)
			if err != nil {
				return finding.Finding{}, err
			}
			if !ok {
				continue // auth failure on a later probe: no signal from it
			}
			probes = append(probes, oobProbe{payload: p, desc: syn.name + " + " + build.name, evidence: ev})
			markers = append(markers, p.marker)
		}
	}
	if len(markers) > 0 {
		hit, err := col.WaitForHits(ctx, markers)
		if err != nil && !errors.Is(err, oast.ErrTimeout) {
			return finding.Finding{}, fmt.Errorf("collaborator wait on %s: %w", rawURL, err)
		}
		if err == nil {
			for _, pr := range probes {
				if pr.payload.marker != hit.Marker {
					continue
				}
				ev := pr.evidence
				ev.Note = appendNote(ev.Note, fmt.Sprintf(
					"the collaborator recorded a %s interaction for marker %s (%s) after this probe injected the %s callback payload — the server executed the injected command",
					hit.Type, hit.Marker, hit.Detail, pr.desc))
				f := cmdiFinding(rawURL, param, method, "critical", ev,
					fmt.Sprintf("proven by an out-of-band %s interaction on the %s payload", hit.Type, pr.desc))
				noteAccountIdentity(&f, accountID)
				return f, nil
			}
		}
	}

	// Family 3 (BODY/mutating path only) — sleep-timing variants: two timing
	// baselines, then a sleep probe per syntax; proof requires the elapsed time
	// to exceed BOTH baselines by cmdiSleepMinExcessSeconds AND to reproduce
	// once. Without the switch + an approved mutating item the dispatch gate
	// never lets this path send a single probe.
	if !isGETLocation(method) {
		baselineMax, ok, err := cmdiTimingBaselines(sendChecked, base)
		if err != nil {
			return finding.Finding{}, err
		}
		if ok {
			sleepCmd := fmt.Sprintf("sleep %d", cmdiSleepSeconds)
			threshold := baselineMax + time.Duration(cmdiSleepMinExcessSeconds)*time.Second
			for _, syn := range cmdiSyntaxes {
				payload := syn.apply(base, sleepCmd)
				ev, elapsed, ok, err := sendChecked(payload)
				if err != nil {
					return finding.Finding{}, err
				}
				if !ok || elapsed < threshold {
					continue
				}
				// Reproduce once: a single slow response is latency, not proof.
				_, elapsed2, ok2, err := sendChecked(payload)
				if err != nil {
					return finding.Finding{}, err
				}
				if !ok2 || elapsed2 < threshold {
					continue
				}
				ev.Note = appendNote(ev.Note, fmt.Sprintf(
					"the %s `%s` payload delayed the response to %s over a %s baseline max, reproduced at %s — the server executed the injected sleep",
					syn.name, sleepCmd, elapsed.Round(time.Millisecond), baselineMax.Round(time.Millisecond), elapsed2.Round(time.Millisecond)))
				f := cmdiFinding(rawURL, param, method, "high", ev,
					fmt.Sprintf("proven by a reproduced time-based differential on the %s variant", syn.name))
				noteAccountIdentity(&f, accountID)
				return f, nil
			}
		}
	}
	return finding.Finding{}, nil
}

// cmdiTimingBaselines measures TWO benign requests and returns their max
// elapsed time. ok=false when a baseline could not be measured (auth failure
// on a later probe); a hard transport error aborts the check.
func cmdiTimingBaselines(send func(string) (finding.Evidence, time.Duration, bool, error), base string) (time.Duration, bool, error) {
	var max time.Duration
	value := base
	if value == "" {
		value = "1"
	}
	for i := 0; i < 2; i++ {
		_, elapsed, ok, err := send(value)
		if err != nil {
			return 0, false, err
		}
		if !ok {
			return 0, false, nil
		}
		if elapsed > max {
			max = elapsed
		}
	}
	return max, true, nil
}

// oobCommandBuilder builds one callback command string for a payload.
type oobCommandBuilder struct {
	name  string
	build func(p oobPayload) string
}

// oobCommandBuilders are the three callback commands crossed with every shell
// syntax: two HTTP-fetch variants (curl, wget) and one DNS-only variant (ping)
// so a target with blocked outbound HTTP can still be proven via its resolver.
func oobCommandBuilders() []oobCommandBuilder {
	return []oobCommandBuilder{
		{"curl", func(p oobPayload) string { return "curl " + p.url }},
		{"wget", func(p oobPayload) string { return "wget " + p.url }},
		{"ping (dns)", func(p oobPayload) string { return "ping -c 1 " + p.host }},
	}
}

// cmdiNonce returns a fresh unique nonce (16 hex chars) for one in-band echo
// payload.
func cmdiNonce() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate command-injection nonce: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func cmdiFinding(rawURL, param, method, severity string, ev finding.Evidence, proof string) finding.Finding {
	loc := fmt.Sprintf("parameter %q", param)
	if !isGETLocation(method) {
		loc = fmt.Sprintf("body field %q", param)
	}
	return finding.Finding{
		Title:       fmt.Sprintf("OS command injection in %s", loc),
		Class:       ClassCommandInjection,
		Severity:    severity,
		Endpoint:    rawURL,
		Consequence: fmt.Sprintf("Input in the %s is executed as an operating-system command on the server (%s), so an attacker can run arbitrary commands — full server compromise, data theft, and lateral movement into the internal network.", loc, proof),
		Remediation: "Never build shell commands or command arguments from user input. Use structured APIs (exec with an argument vector, library calls) instead of a shell, and validate input against a strict allow-list when a command is unavoidable.",
		Evidence:    []finding.Evidence{ev},
		Unverified:  false, // backed by the deterministic nonce-echo / collaborator / timing oracle
	}
}
