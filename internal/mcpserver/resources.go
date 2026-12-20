package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/history"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/cntunglam/rat/internal/report"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const redactedMarker = "[REDACTED]"

// registerResources exposes live engagement state as read-only MCP resources.
// Everything leaving here goes to the client, so every body is redacted
// (baseline); internal/report itself renders raw evidence and is not reused.
func registerResources(s *mcp.Server, eng *Engagement) {
	add := func(uri, name, desc, mime string, body func() (string, error)) {
		s.AddResource(&mcp.Resource{URI: uri, Name: name, Description: desc, MIMEType: mime},
			func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
				text, err := body()
				if err != nil {
					return nil, err
				}
				return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, MIMEType: mime, Text: text}}}, nil
			})
	}
	add("aipentest://findings", "findings", "Two-tier findings: reported and unresolved (redacted)", "application/json",
		func() (string, error) {
			rep, unres := redactedPartition(eng)
			b, err := json.MarshalIndent(map[string][]finding.Finding{"reported": rep, "unresolved": unres}, "", "  ")
			return string(b), err
		})
	add("aipentest://surface", "surface", "Discovered attack surface (redacted)", "application/json",
		func() (string, error) {
			// Read the agent's live surface (discovery updates it, taking a.mu);
			// eng.Surface is only the construction-time snapshot.
			surf := eng.Surface
			if eng.Agent != nil {
				surf = eng.Agent.Surface()
			}
			b, err := json.MarshalIndent(redactSurface(surf), "", "  ")
			return string(b), err
		})
	add("aipentest://report", "report", "Markdown report of the findings (redacted)", "text/markdown",
		func() (string, error) {
			rep, unres := redactedPartition(eng)
			return renderMarkdown(rep, unres), nil
		})
}

func redactedPartition(eng *Engagement) (reported, unresolved []finding.Finding) {
	var all []finding.Finding
	if eng.Store != nil {
		all = eng.Store.List()
	}
	rep, unres := report.Partition(all)
	// MCP mode runs no verify phase and never calls MarkActiveExcept, so a
	// record_finding finding arrives Active=false — which report.Partition
	// routes to the reported tier even when the credibility gate flagged it
	// Unverified (no matching native candidate). The proven tier must never
	// contain an unproven finding, so demote every Unverified finding here.
	proven := make([]finding.Finding, 0, len(rep))
	for _, f := range rep {
		if f.Unverified {
			unres = append(unres, f)
			continue
		}
		proven = append(proven, f)
	}
	return redactAll(proven), redactAll(unres)
}

func redactAll(in []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, 0, len(in))
	for _, f := range in {
		out = append(out, redactFinding(f))
	}
	return out
}

func redactFinding(f finding.Finding) finding.Finding {
	// report.RedactFinding is the canonical export redaction (headers by name,
	// Endpoint/URL/Note/bodies through llm.Redact, secret-exposure bodies
	// fingerprinted). MCP resource text can be forwarded to the client's model,
	// so this surface hardens further: the summary fields are masked, URL
	// queries/fragments are dropped whole (an unkeyed token can ride in them),
	// and a secret-exposure body collapses to the history marker instead of a
	// fingerprint.
	f = report.RedactFinding(f)
	f.Title = llm.Redact(f.Title)
	f.Endpoint = llm.RedactURL(f.Endpoint)
	f.Consequence = llm.Redact(f.Consequence)
	f.Remediation = llm.Redact(f.Remediation)
	body := llm.Redact
	if history.IsSecretExposureClass(f.Class) {
		body = func(string) string { return history.SecretBodyMarker }
	}
	for i := range f.Evidence {
		e := &f.Evidence[i]
		e.Request.URL = llm.RedactURL(e.Request.URL)
		e.Request.Body = bodyOrEmpty(body, e.Request.Body)
		e.Response.Body = bodyOrEmpty(body, e.Response.Body)
	}
	return f
}

// bodyOrEmpty leaves empty bodies empty so a marker doesn't appear where
// there was no body.
func bodyOrEmpty(redact func(string) string, b string) string {
	if b == "" {
		return ""
	}
	return redact(b)
}

func redactHdrs(h map[string]string) map[string]string {
	if h == nil {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		out[k] = llm.RedactHeaderValue(k, v)
	}
	return out
}

func redactSurface(s recon.Surface) recon.Surface {
	out := recon.Surface{}
	for _, e := range s.Endpoints {
		out.Endpoints = append(out.Endpoints, llm.RedactURL(e))
	}
	for _, c := range s.FrontendSecrets {
		out.FrontendSecrets = append(out.FrontendSecrets, recon.SecretCandidate{Value: redactedMarker, Kind: c.Kind, SourceURL: llm.RedactURL(c.SourceURL)})
	}
	// AuthRequired carries crawled URLs like Endpoints, so it is redacted the
	// same way before the surface reaches the model.
	for _, u := range s.AuthRequired {
		out.AuthRequired = append(out.AuthRequired, llm.RedactURL(u))
	}
	if s.Signals != nil {
		out.Signals = make(map[string]recon.HostSignals, len(s.Signals))
		for host, sg := range s.Signals {
			sg.Headers = redactHdrs(sg.Headers)
			sg.Cookies = nil // cookie names/values can carry session material
			metas := make([]string, 0, len(sg.Metas))
			for _, m := range sg.Metas {
				metas = append(metas, llm.Redact(m))
			}
			sg.Metas = metas
			srcs := make([]string, 0, len(sg.ScriptSrcs))
			for _, u := range sg.ScriptSrcs {
				srcs = append(srcs, llm.RedactURL(u))
			}
			sg.ScriptSrcs = srcs
			subs := make([]recon.Subresource, 0, len(sg.Subresources))
			for _, r := range sg.Subresources {
				r.URL = llm.RedactURL(r.URL)
				subs = append(subs, r)
			}
			sg.Subresources = subs
			out.Signals[host] = sg
		}
	}
	return out
}

// mdInline neutralizes a client-controlled string interpolated into the
// markdown report: line separators (CR, LF, U+2028, U+2029, U+0085) become
// spaces, HTML-significant characters are entity-escaped, and markdown control
// characters are backslash-escaped. Recorded finding text therefore renders as
// inert, readable text in the tier the server assigned and can never forge
// report structure (headings, sections, links or raw HTML).
func mdInline(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ", "\u2028", " ", "\u2029", " ", "\u0085", " ").Replace(s)
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	// Backslash first: the escapes added below must not be re-escaped.
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "`", "\\`")
	s = strings.ReplaceAll(s, "*", "\\*")
	s = strings.ReplaceAll(s, "_", "\\_")
	s = strings.ReplaceAll(s, "[", "\\[")
	s = strings.ReplaceAll(s, "]", "\\]")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "#", "\\#")
	return s
}

func renderMarkdown(reported, unresolved []finding.Finding) string {
	var b strings.Builder
	b.WriteString("# aipentest report\n\n")
	section := func(title string, fs []finding.Finding) {
		fmt.Fprintf(&b, "## %s (%d)\n\n", title, len(fs))
		if len(fs) == 0 {
			b.WriteString("None.\n\n")
		}
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. %s\n\n- Severity: %s\n- Class: %s\n- Endpoint: %s\n", i+1, mdInline(f.Title), mdInline(f.Severity), mdInline(f.Class), mdInline(f.Endpoint))
			if f.Verification != "" {
				fmt.Fprintf(&b, "- Verification: %s\n", mdInline(f.Verification))
			}
			if f.Consequence != "" {
				fmt.Fprintf(&b, "\n**Consequence:** %s\n", mdInline(f.Consequence))
			}
			if f.Remediation != "" {
				fmt.Fprintf(&b, "\n**Remediation:** %s\n", mdInline(f.Remediation))
			}
			for _, e := range f.Evidence {
				fmt.Fprintf(&b, "\nEvidence: `%s %s` -> %d\n", e.Request.Method, e.Request.URL, e.Response.Status)
				if e.Note != "" {
					fmt.Fprintf(&b, "\n%s\n", mdInline(e.Note))
				}
			}
			b.WriteString("\n")
		}
	}
	section("Reported findings", reported)
	section("Unresolved (manual review)", unresolved)
	return b.String()
}
