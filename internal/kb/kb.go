// Package kb is the SQLite knowledge base of tech fingerprints, the
// tech->nuclei-tag map and the tech->stack-check map. It is built from the
// embedded, diffable seed.sql; no binary .db is ever committed.
package kb

import (
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed seed.sql
var seedSQL string

// Signature is one fingerprint rule.
type Signature struct {
	Tech, Category, Source, MatchType, MatchValue string
	Confidence                                    int
}

// StackCheckRef names a stack-specific check applicable to a tech.
type StackCheckRef struct {
	Tech, CheckID, Description string
}

// KB wraps the SQLite database.
type KB struct {
	db *sql.DB
}

// Open opens (creating if needed) the database at path, seeding it from the
// embedded SQL when it is empty. Reopening an already-seeded DB is a no-op.
func Open(path string) (*KB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	return finish(db)
}

// OpenMemory opens an in-memory database seeded from the embedded SQL.
func OpenMemory() (*KB, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	// Each connection to :memory: is a separate database; pin to one.
	db.SetMaxOpenConns(1)
	return finish(db)
}

func finish(db *sql.DB) (*KB, error) {
	if err := seed(db); err != nil {
		db.Close()
		return nil, err
	}
	return &KB{db: db}, nil
}

func seed(db *sql.DB) error {
	sum := sha256.Sum256([]byte(seedSQL))
	want := hex.EncodeToString(sum[:])

	var have string
	// Error (e.g. no kb_meta table on a fresh DB) means "not built".
	if err := db.QueryRow(`SELECT value FROM kb_meta WHERE key='seed_sha256'`).Scan(&have); err == nil && have == want {
		return nil // already built from this exact seed
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range []string{"tech_signatures", "tech_nuclei_tags", "tech_exclusive_groups", "tech_checks", "kb_meta"} {
		if _, err := tx.Exec(`DROP TABLE IF EXISTS ` + t); err != nil {
			return fmt.Errorf("kb: reset: %w", err)
		}
	}
	if _, err := tx.Exec(seedSQL); err != nil {
		return fmt.Errorf("kb: seed: %w", err)
	}
	if _, err := tx.Exec(`CREATE TABLE kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO kb_meta (key, value) VALUES ('seed_sha256', ?)`, want); err != nil {
		return err
	}
	return tx.Commit()
}

// Close releases the database.
func (k *KB) Close() error { return k.db.Close() }

// Signatures returns all fingerprint rules.
func (k *KB) Signatures() ([]Signature, error) {
	rows, err := k.db.Query(`SELECT tech, category, source, match_type, match_value, confidence FROM tech_signatures ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Signature
	for rows.Next() {
		var s Signature
		if err := rows.Scan(&s.Tech, &s.Category, &s.Source, &s.MatchType, &s.MatchValue, &s.Confidence); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// NucleiTags returns the distinct nuclei tags for the given techs.
func (k *KB) NucleiTags(techs []string) ([]string, error) {
	if len(techs) == 0 {
		return nil, nil
	}
	q := `SELECT DISTINCT nuclei_tag FROM tech_nuclei_tags WHERE tech IN (` + placeholders(len(techs)) + `) ORDER BY nuclei_tag`
	rows, err := k.db.Query(q, toArgs(techs)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ExcludePeerTags returns the nuclei tags of techs that share an exclusive
// group with a trigger tech (confidently detected) and have no evidence at all.
// protected lists every tech with any evidence (weak included); a peer in it,
// or sharing a tag with it, is never excluded. protected is treated as a
// superset of detected. A peer's tags
// are its tech_nuclei_tags rows, or the tech name when it has none. Any tag
// that also belongs to a detected tech is dropped, so a detected stack is
// never excluded. Nil-safe; empty input returns nil.
func (k *KB) ExcludePeerTags(detected, protectedTechs []string) ([]string, error) {
	if k == nil || len(detected) == 0 {
		return nil, nil
	}
	det := map[string]bool{}
	for _, d := range detected {
		det[d] = true
	}
	for _, d := range protectedTechs {
		det[d] = true
	}
	q := `SELECT DISTINCT tech FROM tech_exclusive_groups WHERE group_name IN (
	        SELECT group_name FROM tech_exclusive_groups WHERE tech IN (` + placeholders(len(detected)) + `)) ORDER BY tech`
	rows, err := k.db.Query(q, toArgs(detected)...)
	if err != nil {
		return nil, err
	}
	var peers []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return nil, err
		}
		if !det[s] {
			peers = append(peers, s)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(peers) == 0 {
		return nil, nil
	}
	protected := map[string]bool{}
	all := append(append([]string{}, detected...), protectedTechs...)
	for _, d := range all {
		protected[d] = true
	}
	dt, err := k.NucleiTags(all)
	if err != nil {
		return nil, err
	}
	for _, t := range dt {
		protected[t] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range peers {
		tags, err := k.NucleiTags([]string{p})
		if err != nil {
			return nil, err
		}
		if len(tags) == 0 {
			tags = []string{p}
		}
		for _, t := range tags {
			if !protected[t] && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// Checks returns stack checks for the given techs, plus generic ("*") checks.
func (k *KB) Checks(techs []string) ([]StackCheckRef, error) {
	args := append(toArgs(techs), "*")
	q := `SELECT tech, check_id, description FROM tech_checks WHERE tech IN (` + placeholders(len(args)) + `) ORDER BY tech, check_id`
	rows, err := k.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StackCheckRef
	for rows.Next() {
		var c StackCheckRef
		if err := rows.Scan(&c.Tech, &c.CheckID, &c.Description); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func toArgs(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
