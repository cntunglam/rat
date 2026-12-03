// Package history is the operator-local, cross-run engagement history
// (history.db). It is appended at the report step. Secret VALUES are masked
// with llm.Redact before any row is written, so a raw secret is never stored.
// Operator-owned data (target hosts, endpoint paths) is stored as-is.
package history

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lamcao/aipentest/internal/finding"
	"github.com/lamcao/aipentest/internal/llm"
	"github.com/lamcao/aipentest/internal/techfp"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS engagements(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL, target TEXT NOT NULL,
  started_at TEXT NOT NULL, outcome TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tech_profiles(
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  host TEXT NOT NULL DEFAULT '',
  server TEXT, backend_langs TEXT, frameworks TEXT, cms TEXT, js_libs TEXT,
  confidence TEXT);
CREATE TABLE IF NOT EXISTS findings(
  engagement_id INTEGER NOT NULL REFERENCES engagements(id),
  class TEXT, severity TEXT, endpoint TEXT, verification TEXT,
  active INTEGER, title TEXT, consequence TEXT, evidence TEXT);
`

// Engagement is the per-run metadata recorded in the history.
type Engagement struct {
	Name    string
	Target  string
	Started time.Time
	Outcome string
}

// History wraps the SQLite history database.
type History struct{ db *sql.DB }

// Open opens (creating if needed) the history database at path.
func Open(path string) (*History, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	if path == ":memory:" {
		db.SetMaxOpenConns(1) // each :memory: connection is a separate database
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("history: init schema at %q: %w", path, err)
	}
	return &History{db: db}, nil
}

// Close releases the database.
func (h *History) Close() error { return h.db.Close() }

func mask(s string) string { return llm.Redact(s) }

// secretBodyMarker replaces a secrets-file evidence body in the durable history
// so no raw secret is ever stored. A secrets-exposure finding's body IS the
// secrets file (an .env with APP_KEY=/DATABASE_URL=, or a bare harvested
// frontend token), and llm.Redact's narrow value regexes miss those, so the
// body is stored as this marker rather than redacted in place.
const secretBodyMarker = "[REDACTED secrets-file body]"

// isSecretExposureClass reports whether a finding's class means its evidence
// body is itself a secret or secrets-bearing (so the body must be stored as a
// marker, not masked): a harvested .env / frontend secret (exposed-secret,
// exposed-secret-source), a spring /actuator/env dump (exposed-config), or a
// .git/config (exposed-vcs). The config/VCS bodies carry unusually-keyed
// credentials — custom env keys, a credential-bearing remote URL — that
// llm.Redact's narrow value regexes do not reliably mask.
func isSecretExposureClass(class string) bool {
	switch class {
	case "exposed-secret", "exposed-secret-source", "exposed-config", "exposed-vcs":
		return true
	}
	return false
}

// IsSecretExposureClass and SecretBodyMarker expose the same policy to other
// outbound surfaces (e.g. the MCP resources) so they stay in lockstep.
func IsSecretExposureClass(class string) bool { return isSecretExposureClass(class) }

// SecretBodyMarker is the placeholder stored in place of a secrets-file body.
const SecretBodyMarker = secretBodyMarker

// evidenceText renders evidence as masked text. Header values are redacted by
// NAME first (llm.RedactHeaderValue catches Cookie/Set-Cookie and
// credential-named headers that the value regexes miss), then the whole
// "key: value" line is masked so Authorization: Basic/Token credentials are
// still caught. For a secrets-exposure finding the request/response body is
// replaced with a marker, because the body is a secrets file whose values
// llm.Redact does not fully mask.
func evidenceText(class string, evs []finding.Evidence) string {
	var b strings.Builder
	hdrs := func(m map[string]string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(mask(k+": "+llm.RedactHeaderValue(k, m[k])) + "\n")
		}
	}
	secretBody := isSecretExposureClass(class)
	body := func(s string) string {
		if secretBody {
			return secretBodyMarker
		}
		return mask(s)
	}
	for _, e := range evs {
		fmt.Fprintf(&b, "%s %s\n", e.Request.Method, mask(e.Request.URL))
		hdrs(e.Request.Headers)
		if e.Request.Body != "" {
			b.WriteString(body(e.Request.Body) + "\n")
		}
		fmt.Fprintf(&b, "-> %d\n", e.Response.Status)
		hdrs(e.Response.Headers)
		if e.Response.Body != "" {
			b.WriteString(body(e.Response.Body) + "\n")
		}
		if e.Note != "" {
			b.WriteString("note: " + mask(e.Note) + "\n")
		}
	}
	return b.String()
}

// Append records one completed engagement with its per-host tech profiles and
// findings in a single transaction. All free-text fields are masked first.
func (h *History) Append(eng Engagement, profiles map[string]techfp.TechProfile, findings []finding.Finding) error {
	tx, err := h.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	started := eng.Started
	if started.IsZero() {
		started = time.Now()
	}
	res, err := tx.Exec(`INSERT INTO engagements(name,target,started_at,outcome) VALUES(?,?,?,?)`,
		mask(eng.Name), mask(eng.Target), started.UTC().Format(time.RFC3339), mask(eng.Outcome))
	if err != nil {
		return err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}

	hosts := make([]string, 0, len(profiles))
	for k := range profiles {
		hosts = append(hosts, k)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		p := profiles[host]
		conf := make([]string, 0, len(p.Confidence))
		for t, c := range p.Confidence {
			conf = append(conf, fmt.Sprintf("%s=%d", t, c))
		}
		sort.Strings(conf)
		if _, err := tx.Exec(`INSERT INTO tech_profiles(engagement_id,host,server,backend_langs,frameworks,cms,js_libs,confidence) VALUES(?,?,?,?,?,?,?,?)`,
			id, host, mask(p.Server), strings.Join(p.BackendLangs, ","), strings.Join(p.Frameworks, ","),
			strings.Join(p.CMS, ","), strings.Join(p.JSLibs, ","), strings.Join(conf, ",")); err != nil {
			return err
		}
	}
	for _, f := range findings {
		active := 0
		if f.Active {
			active = 1
		}
		if _, err := tx.Exec(`INSERT INTO findings(engagement_id,class,severity,endpoint,verification,active,title,consequence,evidence) VALUES(?,?,?,?,?,?,?,?,?)`,
			id, f.Class, f.Severity, mask(f.Endpoint), f.Verification, active,
			mask(f.Title), mask(f.Consequence), evidenceText(f.Class, f.Evidence)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
