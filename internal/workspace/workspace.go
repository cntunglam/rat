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

	"github.com/cntunglam/rat/internal/browserrecon"
	"github.com/cntunglam/rat/internal/config"
	"github.com/cntunglam/rat/internal/finding"
	"github.com/cntunglam/rat/internal/llm"
	"github.com/cntunglam/rat/internal/plan"
	"github.com/cntunglam/rat/internal/recon"
	"github.com/cntunglam/rat/internal/report"
	"github.com/cntunglam/rat/internal/techfp"
)

// ErrLoopCap is returned by RecordLoop once the number of loop-backs exceeds the
// configured maximum. It is a sentinel so a caller can stop the engagement with
// a terminal outcome. Safety property: loop-backs are bounded.
var ErrLoopCap = errors.New("loop-back cap reached")

// Phase values recorded in State.Phase.
const (
	PhaseNew          = "new"
	PhaseDiscovered   = "discovered"
	PhasePlanApproved = "plan-approved"
	PhaseExecuted     = "executed"
	PhaseVerified     = "verified"
	PhaseReported     = "reported"
	// PhaseStopped is a terminal phase set when the engagement is halted short of
	// completion (e.g. the verify loop-back cap was reached). It is distinct from
	// PhaseReported so a later report/run phase does not mistake a halted
	// engagement for one that already produced its report.
	PhaseStopped = "stopped"
)

const (
	stateFile        = "state.json"
	surfaceFile      = "surface.json"
	planFile         = "plan.json"
	resultsFile      = "results.json"
	techProfilesFile = "techprofiles.json"
	sessionFile      = "session.json"
)

func validPhase(p string) bool {
	switch p {
	case PhaseNew, PhaseDiscovered, PhasePlanApproved, PhaseExecuted, PhaseVerified, PhaseReported, PhaseStopped:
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
	// OutOfScopeBlocked accumulates, across phases, how many requests were
	// refused as out of scope, so the final report can warn about it.
	OutOfScopeBlocked int
	// PhaseOutcomes records, per phase name ("discover"/"execute"), why that
	// phase's agent run stopped (the agent's Outcome()). The report consults it so
	// a budget/stall/truncated/iteration-cap stop is never presented as a clean
	// completed run just because the gate advanced.
	PhaseOutcomes map[string]string
	// InjectionSweep is the deterministic injection sweep's coverage: discover
	// records how many candidate parameters the surface offered, execute records
	// how many the sweep exercised. The report prints it as one line; the zero
	// value means no sweep ran and the line is omitted.
	InjectionSweep report.SweepCoverage
	UpdatedAt      time.Time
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
// Findings pass through report.RedactFinding first: results.json must never
// carry live credentials — in evidence headers, bodies, URLs or notes. The
// in-memory store keeps the raw captures for in-flight check logic; the
// redaction is idempotent, so reloading and re-saving (or the report export
// re-redacting) is safe.
func (w *Workspace) SaveResults(s *finding.Store) error {
	return writeJSON(filepath.Join(w.Dir, resultsFile), report.RedactFindings(s.List()))
}

// SaveTechProfiles persists the per-host tech fingerprints produced in discover
// (keyed by host[:port]) so a later phase can thread them back into the agent.
func (w *Workspace) SaveTechProfiles(profiles map[string]techfp.TechProfile) error {
	return writeJSON(filepath.Join(w.Dir, techProfilesFile), profiles)
}

// LoadTechProfiles reads the persisted per-host tech fingerprints. A run that
// produced none (e.g. the kb was unavailable) left no file: that is not an
// error and yields a nil map, so execute still runs with no profiles.
func (w *Workspace) LoadTechProfiles() (map[string]techfp.TechProfile, error) {
	path := filepath.Join(w.Dir, techProfilesFile)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var profiles map[string]techfp.TechProfile
	if err := readJSON(path, &profiles); err != nil {
		return nil, err
	}
	return profiles, nil
}

// SaveSession persists the browser-captured session (cookies, bearer token and
// localStorage) to session.json. This is LOCAL-ONLY state: it holds live
// credentials and is NEVER sent to the provider — mask with Session.Masked()
// for any provider-bound summary. The file is written 0600 like every other
// workspace artifact.
func (w *Workspace) SaveSession(s browserrecon.Session) error {
	return writeJSON(filepath.Join(w.Dir, sessionFile), s)
}

// LoadSession reads the persisted browser session.
func (w *Workspace) LoadSession() (browserrecon.Session, error) {
	var s browserrecon.Session
	err := readJSON(filepath.Join(w.Dir, sessionFile), &s)
	return s, err
}

// transcriptFile returns the per-phase transcript filename.
func transcriptFile(phase string) string { return "phase-" + phase + ".transcript.json" }

// SaveTranscript persists the phase's conversation so a later run of the same
// phase (e.g. after a loop-back) can continue it.
func (w *Workspace) SaveTranscript(phase string, msgs []llm.Message) error {
	return writeJSON(filepath.Join(w.Dir, transcriptFile(phase)), msgs)
}

// LoadTranscript reads the phase's saved conversation. A phase with no saved
// transcript yet is not an error: it returns a nil slice so the first run of a
// phase starts fresh.
func (w *Workspace) LoadTranscript(phase string) ([]llm.Message, error) {
	path := filepath.Join(w.Dir, transcriptFile(phase))
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var msgs []llm.Message
	if err := readJSON(path, &msgs); err != nil {
		return nil, err
	}
	return msgs, nil
}

// RecordLoop appends a LoopEvent, increments the loop-back counter, and returns
// ErrLoopCap once the counter exceeds maxLoopbacks. The event and increment are
// recorded even on the capping call, so the history reflects the attempt; the
// caller is responsible for persisting the state with Save.
func (w *Workspace) RecordLoop(gate, from, to, notes string, maxLoopbacks int) error {
	w.State.LoopHistory = append(w.State.LoopHistory, LoopEvent{
		Gate: gate, From: from, To: to, Notes: notes, At: time.Now().UTC(),
	})
	w.State.Loopbacks++
	if w.State.Loopbacks > maxLoopbacks {
		return ErrLoopCap
	}
	return nil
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
