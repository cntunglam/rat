package checks

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// This file covers PR-3 test row C5 at the oracle level: (a) in-band proof —
// the response resolves a file:// entity showing root:…:0:0: content ABSENT
// from the request; (b) out-of-band proof — a parameter-entity DTD fetch hits
// the collaborator; (c) a server rejecting XML / a non-XML endpoint yields no
// finding. The destructive GATE rows live in internal/agent/oast_tools_test.go.

const passwdLine = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

// C5(a): a vulnerable parser resolves the injected file:// entity into the
// response — a verified xxe finding whose proof pattern is absent from the
// request body.
func TestCheckXXE_InBandFileResolution(t *testing.T) {
	col := newFakeCollaborator()
	var bodies []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if strings.Contains(string(body), `SYSTEM "file:///etc/passwd"`) {
			// A vulnerable parser renders the entity's content into the reply.
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte("<result>" + passwdLine + "</result>"))
			return
		}
		_, _ = w.Write([]byte("<result>ok</result>"))
	})
	f, err := CheckXXE(context.Background(), eng, col, base+"/api/import", "")
	require.NoError(t, err)
	require.Equal(t, ClassXXE, f.Class)
	assert.Equal(t, "xxe", f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.False(t, f.Unverified)
	require.Len(t, f.Evidence, 1)
	ev := f.Evidence[0]
	assert.Equal(t, "POST", ev.Request.Method)
	assert.Contains(t, ev.Response.Body, "root:x:0:0:")
	assert.NotContains(t, ev.Request.Body, "root:x:0:0:", "the proof pattern must be ABSENT from the request")
	assert.Contains(t, ev.Note, "resolved the injected file:// external entity")
	// The in-band proof returns before any OOB probe is sent.
	assert.Len(t, bodies, 1)
	assert.Equal(t, 0, col.waits(), "an in-band proof never waits on the collaborator")
}

// C5(b): the parser does not render entity content in-band, but it FETCHES the
// parameter-entity DTD from the collaborator — the recorded interaction is the
// proof.
func TestCheckXXE_OOBParameterEntityDTDFetch(t *testing.T) {
	col := newFakeCollaborator()
	var bodies []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if strings.Contains(string(body), "<!ENTITY % xxe SYSTEM") {
			// Blind XXE: the parser fetches the external DTD (no in-band output).
			if m := fakeMarkerOf(string(body)); m != "" {
				col.simulate("http", m)
			}
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte("<result>ok</result>"))
	})
	f, err := CheckXXE(context.Background(), eng, col, base+"/soap/service", "")
	require.NoError(t, err)
	require.Equal(t, ClassXXE, f.Class)
	assert.Equal(t, "high", f.Severity)
	assert.Contains(t, f.Evidence[0].Note, "parameter-entity DTD")
	assert.Regexp(t, `marker m\d{7}`, f.Evidence[0].Note)
	assert.Len(t, bodies, 2, "the in-band probe runs first, then the OOB probe")
}

// C5(c): a server that rejects XML (or a non-XML endpoint) yields NO finding —
// neither family matches and the wait window elapses.
func TestCheckXXE_RejectingServerNoFinding(t *testing.T) {
	col := newFakeCollaborator()
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("unsupported media type"))
	})
	f, err := CheckXXE(context.Background(), eng, col, base+"/api/json", "")
	require.NoError(t, err)
	assert.Equal(t, "", f.Class, "a rejecting endpoint must never produce a finding")
	assert.Empty(t, f.Evidence)
}

// Without a collaborator the check degrades to the in-band family only: a
// vulnerable parser is still proven, and only ONE probe is ever sent.
func TestCheckXXE_NilCollaboratorInBandOnly(t *testing.T) {
	var bodies []string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if strings.Contains(string(body), `SYSTEM "file:///etc/passwd"`) {
			_, _ = w.Write([]byte("<result>" + passwdLine + "</result>"))
			return
		}
		_, _ = w.Write([]byte("<result>ok</result>"))
	})
	f, err := CheckXXE(context.Background(), eng, nil, base+"/api/import", "")
	require.NoError(t, err)
	require.Equal(t, ClassXXE, f.Class)
	assert.Len(t, bodies, 1, "no OOB probe without a collaborator")

	// A healthy parser with no collaborator: one probe, no finding.
	eng2, base2 := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<result>ok</result>"))
	})
	f2, err := CheckXXE(context.Background(), eng2, nil, base2+"/api/import", "")
	require.NoError(t, err)
	assert.Equal(t, "", f2.Class)
}

// A collaborator transport failure while waiting for the DTD fetch fails
// closed: an error, never a finding.
func TestCheckXXE_CollaboratorFailureFailsClosed(t *testing.T) {
	col := newFakeCollaborator()
	col.waitErr = context.DeadlineExceeded // any non-ErrTimeout error
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<result>ok</result>"))
	})
	f, err := CheckXXE(context.Background(), eng, col, base+"/api/import", "")
	require.Error(t, err)
	assert.Equal(t, "", f.Class)
}

// The authenticated variant rides the PR-1 plumbing.
func TestCheckXXE_AccountProbeCarriesCredentials(t *testing.T) {
	var auth string
	eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("<result>" + passwdLine + "</result>"))
	})
	f, err := CheckXXE(context.Background(), eng, nil, base+"/api/import", "alice")
	require.NoError(t, err)
	require.Equal(t, ClassXXE, f.Class)
	assert.Equal(t, "Bearer a", auth)
	assert.Contains(t, f.Evidence[0].Note, `probe sent as account "alice"`)
}

// The proof patterns never match a plain echo of the request (a server that
// reflects the XML body back is not vulnerable).
func TestXXEResolvedFilePattern_RequiresContentAbsentFromRequest(t *testing.T) {
	request := xxeInBandPayload()
	// A response merely echoing the request is not proof.
	_, hit := xxeResolvedFilePattern(request, request)
	assert.False(t, hit)
	// Resolved passwd content is proof.
	pat, hit := xxeResolvedFilePattern("<out>"+passwdLine+"</out>", request)
	assert.True(t, hit)
	assert.Contains(t, pat, "passwd")
	// win.ini content is proof.
	_, hit = xxeResolvedFilePattern("; for 16-bit app support\n[fonts]", request)
	assert.True(t, hit)
	// An ordinary JSON/HTML reply is not.
	_, hit = xxeResolvedFilePattern(`{"status":"ok"}`, request)
	assert.False(t, hit)
}
