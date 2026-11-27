package agent

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lamcao/aipentest/internal/checks"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/httpengine"
	"github.com/lamcao/aipentest/internal/llm"
)

func toolDefs() []llm.ToolDef {
	obj := func(s string) json.RawMessage { return json.RawMessage(s) }
	return []llm.ToolDef{
		{Name: "recon", Description: "Return the already-discovered attack surface (endpoints and frontend secret candidates).",
			Schema: obj(`{"type":"object","properties":{}}`)},
		{Name: "http_request", Description: "Send an HTTP request to the target, optionally as an account (omit account_id for anonymous).",
			Schema: obj(`{"type":"object","properties":{"account_id":{"type":"string"},"method":{"type":"string"},"url":{"type":"string"},"headers":{"type":"object","additionalProperties":{"type":"string"}},"body":{"type":"string"}},"required":["method","url"]}`)},
		{Name: "compare_access", Description: "Fetch a resource owned by owner_id as owner_id and as other_id; reports a finding if other_id can access it (IDOR/BOLA).",
			Schema: obj(`{"type":"object","properties":{"owner_id":{"type":"string"},"other_id":{"type":"string"},"url":{"type":"string"}},"required":["owner_id","other_id","url"]}`)},
		{Name: "test_unauthenticated_access", Description: "Fetch a resource with no credentials; reports a finding if it is served.",
			Schema: obj(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)},
		{Name: "record_finding", Description: "Record a verified finding. Evidence captured by earlier tool calls for the same endpoint is attached automatically.",
			Schema: obj(`{"type":"object","properties":{"title":{"type":"string"},"class":{"type":"string"},"severity":{"type":"string"},"endpoint":{"type":"string"},"consequence":{"type":"string"},"remediation":{"type":"string"}},"required":["title","class","severity","endpoint","consequence","remediation"]}`)},
	}
}

func marshal(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// dispatch runs one tool call and returns the raw (unredacted) result text.
// httpengine.ErrBudget is returned wrapped so the loop can stop cleanly.
func (a *Agent) dispatch(tc llm.ToolCall) (string, error) {
	switch tc.Name {
	case "recon":
		return marshal(a.surface)
	case "http_request":
		var args struct {
			AccountID string            `json:"account_id"`
			Method    string            `json:"method"`
			URL       string            `json:"url"`
			Headers   map[string]string `json:"headers"`
			Body      string            `json:"body"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		req := httpengine.Request{Method: args.Method, URL: args.URL, Headers: args.Headers, Body: args.Body}
		var ev finding.Evidence
		var err error
		if args.AccountID == "" {
			ev, err = a.eng.DoAnonymous(req)
		} else {
			ev, err = a.eng.Do(args.AccountID, req)
		}
		if ev.Request.URL != "" {
			a.lastEvidence = []finding.Evidence{ev}
		}
		if err != nil {
			return "", err
		}
		return marshal(ev)
	case "compare_access":
		var args struct {
			OwnerID string `json:"owner_id"`
			OtherID string `json:"other_id"`
			URL     string `json:"url"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		f, err := checks.CompareAccess(a.eng, args.OwnerID, args.OtherID, args.URL)
		return a.checkResult(f, err)
	case "test_unauthenticated_access":
		var args struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(tc.Args, &args); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		f, err := checks.CheckUnauthenticatedAccess(a.eng, args.URL)
		return a.checkResult(f, err)
	case "record_finding":
		var f finding.Finding
		if err := json.Unmarshal(tc.Args, &f); err != nil {
			return "", fmt.Errorf("invalid args: %w", err)
		}
		// The model only ever sees redacted evidence, so attach the raw
		// originals captured by the native tools instead of its copy.
		// Model-supplied evidence is never accepted.
		f.Evidence = a.rawEvidenceFor(f)
		id := a.store.Add(f)
		return marshal(map[string]string{"recorded": id})
	default:
		return "", fmt.Errorf("unknown tool %q", tc.Name)
	}
}

func (a *Agent) checkResult(f *finding.Finding, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if f == nil {
		return `{"result":"no finding: access appears properly controlled"}`, nil
	}
	a.candidates = append(a.candidates, *f)
	return marshal(f)
}

func (a *Agent) rawEvidenceFor(f finding.Finding) []finding.Evidence {
	for i := len(a.candidates) - 1; i >= 0; i-- {
		if a.candidates[i].Endpoint == f.Endpoint {
			return a.candidates[i].Evidence
		}
	}
	// Only reuse the last http_request evidence if it is for this endpoint;
	// no evidence is better than unrelated evidence.
	if len(a.lastEvidence) > 0 && a.lastEvidence[0].Request.URL == f.Endpoint {
		return a.lastEvidence
	}
	return nil
}

func isBudget(err error) bool { return errors.Is(err, httpengine.ErrBudget) }
