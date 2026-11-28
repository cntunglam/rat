// Package finding defines the structured findings and captured evidence
// produced by the pentest agent, and an in-memory store for them.
package finding

// CapturedRequest is the exact HTTP request that was sent.
type CapturedRequest struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// CapturedResponse is the exact HTTP response that was received.
type CapturedResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// Evidence pairs a request with its response and an optional note.
type Evidence struct {
	Request  CapturedRequest  `json:"request"`
	Response CapturedResponse `json:"response"`
	Note     string           `json:"note,omitempty"`
}

// Finding is a single verified security issue with supporting evidence.
type Finding struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Class       string     `json:"class"`
	Severity    string     `json:"severity"`
	Endpoint    string     `json:"endpoint"`
	Consequence string     `json:"consequence"`
	Remediation string     `json:"remediation"`
	Evidence    []Evidence `json:"evidence"`
	// Unverified is true when no successful endpoint-matched native check
	// backs this finding. Such findings are kept but must be presented as
	// unproven so they are never reported as verified.
	Unverified bool `json:"unverified,omitempty"`
	// Active is true when the finding was produced by executing an approved
	// plan item; false for passive observations made during discover.
	Active bool `json:"active,omitempty"`
	// Verification is the verify-phase outcome: "verified", "rejected",
	// "needs_rerun", or "" (not yet verified / passive).
	Verification string `json:"verification,omitempty"`
}
