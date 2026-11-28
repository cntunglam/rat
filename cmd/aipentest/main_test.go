package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain keeps every test from writing the operator's real history.db.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "aipentest-history")
	if err != nil {
		panic(err)
	}
	historyPath = func() string { return filepath.Join(dir, "history.db") }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
