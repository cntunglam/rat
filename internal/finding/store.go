package finding

import (
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

// Store is a concurrency-safe in-memory collection of findings.
type Store struct {
	mu       sync.Mutex
	findings []Finding
	byKey    map[string]string // dedupe key -> ID
	maxID    int               // highest numeric ID issued or loaded
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{byKey: map[string]string{}}
}

// Add stores f and returns its ID. A finding identified by the same
// Class+Endpoint as an existing one is not added again (the first, evidence-
// bearing one wins); the existing ID is returned. Keying on class+endpoint
// (not the title) collapses the same vulnerability re-reported with different
// wording — a finding IS its (class, endpoint).
func (s *Store) Add(f Finding) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := f.Class + "|" + f.Endpoint
	if id, ok := s.byKey[key]; ok {
		return id
	}
	s.maxID++
	f.ID = fmt.Sprintf("F-%03d", s.maxID)
	s.findings = append(s.findings, f)
	s.byKey[key] = f.ID
	return f.ID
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

// ExportJSON writes all findings as an indented JSON array.
func (s *Store) ExportJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s.List())
}
