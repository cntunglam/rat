package finding

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/cntunglam/rat/internal/audit"
)

// Store is a concurrency-safe in-memory collection of findings.
type Store struct {
	mu       sync.Mutex
	findings []Finding
	byKey    map[string]string // dedupe key -> ID
	maxID    int               // highest numeric ID issued or loaded
	audit    audit.Sink        // optional; nil => no audit logging
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{byKey: map[string]string{}}
}

// Reset drops every finding and the dedupe state, keeping the audit sink.
func (s *Store) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings = nil
	s.byKey = map[string]string{}
	s.maxID = 0
}

// SetAudit sets the audit sink that Add logs finding events to. A nil sink
// disables logging; the call is nil-safe (a nil *audit.Log is itself a valid
// no-op Sink).
func (s *Store) SetAudit(sink audit.Sink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit = sink
}

// Add stores f and returns its ID. A finding identified by the same
// Class+Endpoint as an existing one is normally not added again (the first,
// evidence-bearing one wins); the existing ID is returned. Keying on
// class+endpoint (not the title) collapses the same vulnerability re-reported
// with different wording — a finding IS its (class, endpoint).
//
// Exception — verification upgrade: when the incoming finding is verified
// (Unverified==false) and the stored one is not, the stored one is REPLACED in
// place (same ID and slot). This keeps first-wins from discarding native proof
// when an earlier passive/unverified record (a discover-phase floor finding, or a
// model record_finding using the same class) pre-empts the later proven finding.
// A later unverified finding never downgrades a verified one.
//
// When an audit sink is set and the finding is actually added or upgraded (not a
// dedupe drop), Add emits one "finding" event under the span carried by ctx. A
// deduped drop logs nothing.
func (s *Store) Add(ctx context.Context, f Finding) string {
	s.mu.Lock()
	key := f.Class + "|" + f.Endpoint
	if id, ok := s.byKey[key]; ok {
		for i := range s.findings {
			if s.findings[i].ID != id {
				continue
			}
			if s.findings[i].Unverified && !f.Unverified { // verified upgrades unverified
				f.ID = id
				s.findings[i] = f
				sink := s.audit
				s.mu.Unlock()
				if sink != nil {
					s.logFinding(ctx, sink, f)
				}
				return id
			}
			break
		}
		s.mu.Unlock()
		return id
	}
	s.maxID++
	f.ID = fmt.Sprintf("F-%03d", s.maxID)
	s.findings = append(s.findings, f)
	s.byKey[key] = f.ID
	sink := s.audit
	s.mu.Unlock()

	if sink != nil {
		s.logFinding(ctx, sink, f)
	}
	return f.ID
}

// Supersede stores f, REPLACING any existing finding with the same
// Class+Endpoint (keeping its ID and position); otherwise it adds f. Used to
// promote a review concern to a proven finding. Returns the ID.
func (s *Store) Supersede(ctx context.Context, f Finding) string {
	s.mu.Lock()
	key := f.Class + "|" + f.Endpoint
	id, ok := s.byKey[key]
	if !ok {
		s.mu.Unlock()
		return s.Add(ctx, f)
	}
	f.ID = id
	for i := range s.findings {
		if s.findings[i].ID == id {
			s.findings[i] = f
			break
		}
	}
	sink := s.audit
	s.mu.Unlock()
	if sink != nil {
		s.logFinding(ctx, sink, f)
	}
	return id
}

// logFinding emits one "finding" audit event. The raw endpoint goes only in
// Target (audit.Log redacts it). It falls back to a fresh span with phase
// "unknown" when ctx carries none, so the event is never dropped — the same
// fallback the HTTP engine uses.
func (s *Store) logFinding(ctx context.Context, sink audit.Sink, f Finding) {
	sp, ok := audit.SpanFrom(ctx)
	if !ok {
		sp = audit.Span{ID: audit.NewSpanID(), Phase: "unknown"}
	}
	detail, _ := json.Marshal(struct {
		Unverified bool `json:"unverified"`
		Active     bool `json:"active"`
	}{Unverified: f.Unverified, Active: f.Active})
	sink.Log(audit.Event{
		Phase: sp.Phase, Kind: "finding", SpanID: sp.ID, ParentID: sp.ParentID,
		Target: f.Endpoint, Summary: f.Class + " " + f.Severity,
		Detail: string(detail), Outcome: f.Class,
	})
}

// List returns a copy of the findings in insertion order.
func (s *Store) List() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, len(s.findings))
	copy(out, s.findings)
	return out
}

// Load replaces the store's contents with findings decoded from r, the
// inverse of ExportJSON. Stored IDs are preserved, the dedupe index is
// rebuilt, and the next-ID counter is set to the highest stored numeric ID
// (F-<n>) so a later Add never reuses an ID, even if stored IDs have gaps.
// A duplicate class+endpoint key or duplicate ID is an error. On any error
// the store is left unchanged.
func (s *Store) Load(r io.Reader) error {
	var in []Finding
	if err := json.NewDecoder(r).Decode(&in); err != nil {
		return fmt.Errorf("load findings: %w", err)
	}
	byKey := make(map[string]string, len(in))
	ids := make(map[string]bool, len(in))
	maxID := 0
	for _, f := range in {
		key := f.Class + "|" + f.Endpoint
		if _, dup := byKey[key]; dup {
			return fmt.Errorf("load findings: duplicate finding %q", key)
		}
		if ids[f.ID] {
			return fmt.Errorf("load findings: duplicate id %q", f.ID)
		}
		byKey[key] = f.ID
		ids[f.ID] = true
		var n int
		if _, err := fmt.Sscanf(f.ID, "F-%d", &n); err == nil && n > maxID {
			maxID = n
		}
	}
	if in == nil {
		in = []Finding{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findings = in
	s.byKey = byKey
	s.maxID = maxID
	return nil
}

// MarkActiveExcept sets Active=true on every finding whose ID is not in keep.
// The execute phase uses it to flag findings produced by executing approved
// tests (active) while leaving the discover phase's passive findings (whose IDs
// are snapshotted into keep before the execute run) unchanged.
func (s *Store) MarkActiveExcept(keep map[string]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.findings {
		if !keep[s.findings[i].ID] {
			s.findings[i].Active = true
		}
	}
}

// MarkVerifiedUnset marks every active finding that has no verification outcome
// yet as "verified". The results gate calls it when it advances: accepting the
// results confirms the findings the verifier did not individually reject or
// send back for a re-run.
func (s *Store) MarkVerifiedUnset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.findings {
		if s.findings[i].Active && !s.findings[i].Unverified && s.findings[i].Verification == "" {
			s.findings[i].Verification = "verified"
		}
	}
}

// DemoteUnverifiedToConcerns marks every Unverified finding as a manual-review
// concern and returns how many were demoted. The results gate uses it when a
// re-verification round has already run: an unverified finding has no native
// oracle that could ever prove it, so looping again cannot change the outcome —
// demoting keeps it visible in the review tier while letting the engagement
// conclude instead of burning the loop budget.
func (s *Store) DemoteUnverifiedToConcerns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for i := range s.findings {
		f := &s.findings[i]
		if !f.Unverified || f.Verification == "concern" {
			continue
		}
		f.Verification = "concern"
		n++
	}
	return n
}

// ExportJSON writes all findings as an indented JSON array.
func (s *Store) ExportJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s.List())
}
