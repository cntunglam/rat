package finding

import (
	"bytes"
	"encoding/json"
	"testing"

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
	id := s.Add(sample())
	require.Equal(t, "F-001", id)
	l := s.List()
	require.Len(t, l, 1)
	require.Equal(t, "F-001", l[0].ID)
}

func TestStore_DeduplicatesSameClassEndpointTitle(t *testing.T) {
	s := NewStore()
	a := s.Add(sample())
	b := s.Add(sample())
	require.Equal(t, a, b)
	require.Len(t, s.List(), 1)
}

func TestStore_ExportJSONRoundTrips(t *testing.T) {
	s := NewStore()
	s.Add(sample())
	var buf bytes.Buffer
	require.NoError(t, s.ExportJSON(&buf))
	var got []Finding
	require.NoError(t, json.Unmarshal(buf.Bytes(), &got))
	require.Equal(t, s.List(), got)
}

func TestStore_DedupesSameClassEndpointDifferentTitle(t *testing.T) {
	s := NewStore()
	f1 := sample()
	f1.Title = "IDOR on users"
	f2 := sample()
	f2.Title = "Broken access control (IDOR) - users endpoint"
	a := s.Add(f1)
	b := s.Add(f2)
	require.Equal(t, a, b)            // same class+endpoint -> deduped despite different titles
	require.Len(t, s.List(), 1)
	require.Equal(t, "IDOR on users", s.List()[0].Title) // first one wins
}
