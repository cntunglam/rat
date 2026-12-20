package checks

import (
	"context"
	"fmt"
	"regexp"
	"sync"

	"github.com/cntunglam/rat/internal/oast"
)

// fakeCollaborator is a scripted oast.Collaborator for the OOB-oracle tests:
// deterministic markers (m0000001, m0000002, …), programmable hits and errors,
// and a record of every WaitForHits request. The fake's host is the reserved
// .test TLD, so payload URLs never name a routable host and the tests stay
// hermetic (no DNS, no external network).
type fakeCollaborator struct {
	mu        sync.Mutex
	n         int
	hits      []oast.Hit
	waitCalls [][]string

	// knobs
	waitErr    error // non-nil => WaitForHits returns this error
	payloadErr error // non-nil => PayloadURL/CallbackHost fail
	baseHost   string
}

func newFakeCollaborator() *fakeCollaborator {
	return &fakeCollaborator{baseHost: "oast.test"}
}

func (f *fakeCollaborator) NewMarker() (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return fmt.Sprintf("m%07d", f.n), nil
}

func (f *fakeCollaborator) PayloadURL(marker string) (string, error) {
	if f.payloadErr != nil {
		return "", f.payloadErr
	}
	return "https://" + marker + ".corr." + f.host() + "/", nil
}

func (f *fakeCollaborator) CallbackHost(marker string) (string, error) {
	if f.payloadErr != nil {
		return "", f.payloadErr
	}
	return marker + ".corr." + f.host(), nil
}

func (f *fakeCollaborator) WaitForHits(ctx context.Context, markers []string) (oast.Hit, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waitCalls = append(f.waitCalls, append([]string(nil), markers...))
	if f.waitErr != nil {
		return oast.Hit{}, f.waitErr
	}
	want := map[string]bool{}
	for _, m := range markers {
		want[m] = true
	}
	for _, h := range f.hits {
		if want[h.Marker] {
			return h, nil
		}
	}
	return oast.Hit{}, oast.ErrTimeout
}

func (f *fakeCollaborator) ServerURL() string { return "https://" + f.host() }

func (f *fakeCollaborator) host() string {
	if f.baseHost == "" {
		return "oast.test"
	}
	return f.baseHost
}

// simulate records an interaction exactly as the real collaborator would see
// it after the target fetched/resolved a marked payload.
func (f *fakeCollaborator) simulate(hitType, marker string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits = append(f.hits, oast.Hit{Type: hitType, Marker: marker, Detail: marker + ".corr." + f.host()})
}

// waits returns the number of WaitForHits calls made.
func (f *fakeCollaborator) waits() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.waitCalls)
}

// fakeMarkerRe extracts a fakeCollaborator marker from an injected payload
// (the marker is the first label of the callback host).
var fakeMarkerRe = regexp.MustCompile(`(m\d{7})\.corr\.`)

func fakeMarkerOf(s string) string {
	if m := fakeMarkerRe.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}
