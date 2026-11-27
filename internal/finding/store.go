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
	f.ID = fmt.Sprintf("F-%03d", len(s.findings)+1)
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

// ExportJSON writes all findings as an indented JSON array.
func (s *Store) ExportJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(s.List())
}
