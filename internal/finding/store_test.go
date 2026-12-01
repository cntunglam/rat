package finding

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/lamcao/aipentest/internal/audit"
	"github.com/stretchr/testify/require"
)

func sample() Finding {
	return Finding{
		Title: "Missing auth", Class: "broken-access-control", Severity: "high",
		Endpoint: "GET /api/users", Consequence: "data exposure", Remediation: "require auth",
		Evidence: []Evidence{{
			Request:  CapturedRequest{Method: "GET", URL: "http://x/api/users", Headers: map[string]string{"A": "b"}, Body: "rq"},
			Response: CapturedResponse{Status: 200, Headers: map[string]string{"C": "d"}, Body: "rs"},
			Note:     "n",
		}},
	}
}

func TestStore_AddAssignsIDAndLists(t *testing.T) {
	s := NewStore()
	id := s.Add(context.Background(), sample())
	require.Equal(t, "F-001", id)
	l := s.List()
	require.Len(t, l, 1)
	require.Equal(t, "F-001", l[0].ID)
}

func TestStore_DeduplicatesSameClassEndpointTitle(t *testing.T) {
	s := NewStore()
	a := s.Add(context.Background(), sample())
	b := s.Add(context.Background(), sample())
	require.Equal(t, a, b)
	require.Len(t, s.List(), 1)
}

func TestStore_ExportJSONRoundTrips(t *testing.T) {
	s := NewStore()
	s.Add(context.Background(), sample())
	var buf bytes.Buffer
	require.NoError(t, s.ExportJSON(&buf))
	var got []Finding
	require.NoError(t, json.Unmarshal(buf.Bytes(), &got))
	require.Equal(t, s.List(), got)
}

func TestStore_ExportThenLoadRoundTrips(t *testing.T) {
	s := NewStore()
	active := sample()
	active.Active = true
	active.Verification = "verified"
	s.Add(context.Background(), active)
	passive := sample()
	passive.Endpoint = "GET /api/other"
	s.Add(context.Background(), passive)

	var buf bytes.Buffer
	require.NoError(t, s.ExportJSON(&buf))
	s2 := NewStore()
	require.NoError(t, s2.Load(&buf))
	require.Equal(t, s.List(), s2.List())
	require.True(t, s2.List()[0].Active)
	require.Equal(t, "verified", s2.List()[0].Verification)
	// Loaded store keeps dedupe and ID sequencing.
	require.Equal(t, "F-001", s2.Add(context.Background(), active))
	third := sample()
	third.Endpoint = "GET /api/third"
	require.Equal(t, "F-003", s2.Add(context.Background(), third))
}

func TestFinding_PassiveKeepsUnverifiedSemantics(t *testing.T) {
	s := NewStore()
	f := sample()
	f.Unverified = true
	s.Add(context.Background(), f)
	var buf bytes.Buffer
	require.NoError(t, s.ExportJSON(&buf))
	require.NotContains(t, buf.String(), `"active"`)
	require.NotContains(t, buf.String(), `"verification"`)
	s2 := NewStore()
	require.NoError(t, s2.Load(&buf))
	got := s2.List()[0]
	require.True(t, got.Unverified)
	require.False(t, got.Active)
	require.Equal(t, "", got.Verification)
}

func TestStore_AddAfterLoadContinuesIDs(t *testing.T) {
	s := NewStore()
	for _, ep := range []string{"/a", "/b", "/c"} {
		f := sample()
		f.Endpoint = ep
		s.Add(context.Background(), f)
	}
	var buf bytes.Buffer
	require.NoError(t, s.ExportJSON(&buf))
	s2 := NewStore()
	require.NoError(t, s2.Load(&buf))
	n := sample()
	n.Endpoint = "/d"
	require.Equal(t, "F-004", s2.Add(context.Background(), n))
}

func TestStore_LoadWithGapDoesNotReuseID(t *testing.T) {
	in := `[{"id":"F-001","class":"c","endpoint":"a"},{"id":"F-003","class":"c","endpoint":"b"}]`
	s := NewStore()
	require.NoError(t, s.Load(strings.NewReader(in)))
	n := sample()
	n.Endpoint = "/new"
	require.Equal(t, "F-004", s.Add(context.Background(), n))
}

func TestStore_LoadRejectsDuplicateKeyAndLeavesStoreUnchanged(t *testing.T) {
	s := NewStore()
	s.Add(context.Background(), sample())
	in := `[{"id":"F-001","class":"c","endpoint":"a"},{"id":"F-002","class":"c","endpoint":"a"}]`
	require.Error(t, s.Load(strings.NewReader(in)))
	require.Len(t, s.List(), 1)
	require.Equal(t, "broken-access-control", s.List()[0].Class)
}

func TestStore_DedupesSameClassEndpointDifferentTitle(t *testing.T) {
	s := NewStore()
	f1 := sample()
	f1.Title = "IDOR on users"
	f2 := sample()
	f2.Title = "Broken access control (IDOR) - users endpoint"
	a := s.Add(context.Background(), f1)
	b := s.Add(context.Background(), f2)
	require.Equal(t, a, b) // same class+endpoint -> deduped despite different titles
	require.Len(t, s.List(), 1)
	require.Equal(t, "IDOR on users", s.List()[0].Title) // first one wins
}

// fakeSink records every event it receives.
type fakeSink struct{ events []audit.Event }

func (f *fakeSink) Log(e audit.Event) { f.events = append(f.events, e) }

func TestStore_AddLogsFindingEvent(t *testing.T) {
	s := NewStore()
	sink := &fakeSink{}
	s.SetAudit(sink)
	ctx := audit.WithSpan(context.Background(), audit.Span{ID: "s1", Phase: "execute"})

	id := s.Add(ctx, sample())
	require.Equal(t, "F-001", id)

	require.Len(t, sink.events, 1)
	e := sink.events[0]
	require.Equal(t, "finding", e.Kind)
	require.Equal(t, "s1", e.SpanID)
	require.Equal(t, "execute", e.Phase)
	// Summary carries class + severity; Outcome carries the class.
	require.Equal(t, "broken-access-control high", e.Summary)
	require.Equal(t, "broken-access-control", e.Outcome)
	// The raw endpoint travels in Target; audit.Log applies RedactURL, so the
	// store must hand over the unredacted endpoint here.
	require.Equal(t, "GET /api/users", e.Target)
	require.Contains(t, e.Detail, "unverified")
	require.Contains(t, e.Detail, "active")
}

func TestStore_AddNoSinkUnchanged(t *testing.T) {
	s := NewStore()
	// No sink set: Add behaves exactly as today (dedupe + ID assignment).
	ctx := context.Background()
	require.Equal(t, "F-001", s.Add(ctx, sample()))
	require.Equal(t, "F-001", s.Add(ctx, sample())) // deduped
	require.Len(t, s.List(), 1)

	other := sample()
	other.Endpoint = "GET /api/other"
	require.Equal(t, "F-002", s.Add(ctx, other))
	require.Len(t, s.List(), 2)
}

func TestStore_Supersede(t *testing.T) {
	s := NewStore()
	ctx := context.Background()
	id := s.Add(ctx, Finding{Title: "concern", Class: "csrf", Endpoint: "https://a/x", Verification: "concern"})

	require.Equal(t, id, s.Supersede(ctx, Finding{Title: "proven", Class: "csrf", Endpoint: "https://a/x"}))
	list := s.List()
	require.Len(t, list, 1)
	require.Equal(t, "proven", list[0].Title)
	require.Equal(t, id, list[0].ID)

	id2 := s.Supersede(ctx, Finding{Title: "other", Class: "csrf", Endpoint: "https://a/y"})
	require.NotEqual(t, id, id2)
	require.Len(t, s.List(), 2)
}

func TestStore_SupersedeMiddleKeepsOthers(t *testing.T) {
	s := NewStore()
	ctx := context.Background()
	a := s.Add(ctx, Finding{Title: "a", Class: "csrf", Endpoint: "e1"})
	b := s.Add(ctx, Finding{Title: "b", Class: "csrf", Endpoint: "e2"})
	c := s.Add(ctx, Finding{Title: "c", Class: "csrf", Endpoint: "e3"})
	require.Equal(t, b, s.Supersede(ctx, Finding{Title: "b2", Class: "csrf", Endpoint: "e2", Active: true}))
	l := s.List()
	require.Len(t, l, 3)
	require.Equal(t, []string{a, b, c}, []string{l[0].ID, l[1].ID, l[2].ID})
	require.Equal(t, []string{"a", "b2", "c"}, []string{l[0].Title, l[1].Title, l[2].Title})
	require.False(t, l[0].Active)
	require.True(t, l[1].Active)
	require.False(t, l[2].Active)
}
