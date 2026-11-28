// Package workspace persists the on-disk state of a phased engagement so the
// discover/approve/execute/verify/report phases can run as separate commands.
package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/lamcao/aipentest/internal/config"
	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/plan"
	"github.com/lamcao/aipentest/internal/recon"
)

// Phase values recorded in State.Phase.
const (
	PhaseNew          = "new"
	PhaseDiscovered   = "discovered"
	PhasePlanApproved = "plan-approved"
	PhaseExecuted     = "executed"
	PhaseVerified     = "verified"
	PhaseReported     = "reported"
)

const (
	stateFile   = "state.json"
	surfaceFile = "surface.json"
	planFile    = "plan.json"
	resultsFile = "results.json"
)

func validPhase(p string) bool {
	switch p {
	case PhaseNew, PhaseDiscovered, PhasePlanApproved, PhaseExecuted, PhaseVerified, PhaseReported:
		return true
	}
	return false
}

// Consumed tracks resources spent across phases.
type Consumed struct {
	Requests int
	Tokens   int
	Duration time.Duration
}

// LoopEvent records one gate-driven loopback between phases.
type LoopEvent struct {
	Gate, From, To, Notes string
	At                    time.Time
}

// State is the persisted engagement progress.
type State struct {
	Phase        string
	Loopbacks    int
	LoopHistory  []LoopEvent
	Consumed     Consumed
	ConfigDigest string
	UpdatedAt    time.Time
}

// Workspace is an engagement directory plus its loaded state.
type Workspace struct {
	Dir   string
	State State
}

// Create makes dir (if needed) and writes an initial state with PhaseNew.
func Create(dir, configDigest string) (*Workspace, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create workspace %q: %w", dir, err)
	}
	if _, err := os.Stat(filepath.Join(dir, stateFile)); err == nil {
		return nil, fmt.Errorf("workspace already exists at %q", dir)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("check workspace %q: %w", dir, err)
	}
	w := &Workspace{Dir: dir, State: State{Phase: PhaseNew, ConfigDigest: configDigest}}
	if err := w.Save(); err != nil {
		return nil, err
	}
	return w, nil
}

// Open loads an existing workspace; it errors if state.json is absent.
func Open(dir string) (*Workspace, error) {
	w := &Workspace{Dir: dir}
	if err := readJSON(filepath.Join(dir, stateFile), &w.State); err != nil {
		return nil, fmt.Errorf("open workspace %q: %w", dir, err)
	}
	if !validPhase(w.State.Phase) {
		return nil, fmt.Errorf("open workspace %q: unknown phase %q", dir, w.State.Phase)
	}
	return w, nil
}

// Save writes state.json, stamping UpdatedAt.
func (w *Workspace) Save() error {
	w.State.UpdatedAt = time.Now().UTC()
	return writeJSON(filepath.Join(w.Dir, stateFile), w.State)
}

// LoadSurface reads the recon surface saved by discovery.
func (w *Workspace) LoadSurface() (recon.Surface, error) {
	var s recon.Surface
	err := readJSON(filepath.Join(w.Dir, surfaceFile), &s)
	return s, err
}

// SaveSurface persists the recon surface.
func (w *Workspace) SaveSurface(s recon.Surface) error {
	return writeJSON(filepath.Join(w.Dir, surfaceFile), s)
}

// LoadPlan reads the proposed/approved plan items.
func (w *Workspace) LoadPlan() ([]plan.Item, error) {
	var items []plan.Item
	err := readJSON(filepath.Join(w.Dir, planFile), &items)
	return items, err
}

// SavePlan persists the plan items.
func (w *Workspace) SavePlan(items []plan.Item) error {
	return writeJSON(filepath.Join(w.Dir, planFile), items)
}

// LoadResults reads the persisted findings into a new store.
func (w *Workspace) LoadResults() (*finding.Store, error) {
	path := filepath.Join(w.Dir, resultsFile)
	var raw json.RawMessage
	if err := readJSON(path, &raw); err != nil {
		return nil, err
	}
	s := finding.NewStore()
	if err := s.Load(bytes.NewReader(raw)); err != nil {
		return nil, fmt.Errorf("parse %q: %w", path, err)
	}
	return s, nil
}

// SaveResults persists the findings store (same JSON shape as ExportJSON).
func (w *Workspace) SaveResults(s *finding.Store) error {
	return writeJSON(filepath.Join(w.Dir, resultsFile), s.List())
}

// ConfigDigest is a stable SHA-256 hex over the config's identity fields
// (Name, Targets, Scope), used to detect a workspace reused with a different config.
func ConfigDigest(cfg *config.Engagement) string {
	id := struct {
		Name    string
		Targets []string
		Scope   config.Scope
	}{cfg.Name, nonNil(cfg.Targets), config.Scope{
		InScope:    nonNil(cfg.Scope.InScope),
		OutOfScope: nonNil(cfg.Scope.OutOfScope),
	}}
	// Marshalling this plain struct cannot fail.
	b, _ := json.Marshal(id)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// nonNil normalizes a nil slice to empty so nil and [] digest identically.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %q: %w", path, err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("parse %q: %w", path, err)
	}
	return nil
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %q: %w", path, err)
	}
	// Atomic replace: a crash mid-write must never leave a truncated file.
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return fmt.Errorf("write %q: %w", path, err)
	}
	tmpName := tmp.Name()
	cleanup := func(err error) error {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("write %q: %w", path, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return cleanup(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return cleanup(err)
	}
	if err := tmp.Sync(); err != nil {
		return cleanup(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("write %q: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("write %q: %w", path, err)
	}
	return nil
}
