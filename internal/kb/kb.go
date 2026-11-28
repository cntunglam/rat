// Package kb is the SQLite knowledge base of tech fingerprints, the
// tech->nuclei-tag map and the tech->stack-check map. It is built from the
// embedded, diffable seed.sql; no binary .db is ever committed.
package kb

import (
	"database/sql"
	_ "embed"
	"fmt"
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
	var n int
	err := db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name='tech_signatures'`).Scan(&n)
	if err != nil {
		return fmt.Errorf("kb: inspect: %w", err)
	}
	if n > 0 {
		return nil // already built
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(seedSQL); err != nil {
		tx.Rollback()
		return fmt.Errorf("kb: seed: %w", err)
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
