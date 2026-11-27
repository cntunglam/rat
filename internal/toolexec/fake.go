package toolexec

import "context"

// FakeRunner is a canned Runner for tests in other packages.
type FakeRunner struct {
	Avail  map[string]bool
	Stdout map[string][]byte
	Stderr map[string][]byte
	Errs   map[string]error
	Calls  [][]string
}

// Available returns Avail[name].
func (f *FakeRunner) Available(name string) bool { return f.Avail[name] }

// Run records the call and returns the canned results for name.
func (f *FakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.Calls = append(f.Calls, append([]string{name}, args...))
	return f.Stdout[name], f.Stderr[name], f.Errs[name]
}
