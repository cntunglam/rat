package checks

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/lamcao/aipentest/internal/llm"
	"github.com/lamcao/aipentest/internal/recon"
)

// errProvider is an llm.Provider that always fails — the surfacer must then emit
// nothing (no concern without a model rationale).
type errProvider struct{}

func (errProvider) Chat(context.Context, []llm.Message, []llm.ToolDef) (llm.Response, error) {
	return llm.Response{}, errors.New("provider down")
}

func TestInjectionConcernCandidates_SignalGrounded(t *testing.T) {
	surface := recon.Surface{
		Endpoints: []string{
			"/exec?cmd=ls",            // cmdi: param cmd AND path token exec
			"/data/report.xml",        // xxe: .xml extension
			"/soap/Service?wsdl",      // xxe: soap path token AND ?wsdl
			"/about",                  // clean
			"/shipping/important/zip", // token-exact negatives: must NOT trip ping/import/dns
		},
	}
	cands := InjectionConcernCandidates(surface)

	// Index by endpoint+class for assertions.
	byKey := map[string]ConcernCandidate{}
	for _, c := range cands {
		byKey[c.Class+"|"+c.Endpoint] = c
	}

	cmdi, ok := byKey[ClassCommandInjection+"|/exec?cmd=ls"]
	require.True(t, ok, "the cmd= endpoint must yield a command-injection candidate")
	assert.Contains(t, cmdi.Signal, "param=cmd")
	assert.Contains(t, cmdi.Signal, "path-token=exec")

	_, ok = byKey[ClassXXE+"|/data/report.xml"]
	require.True(t, ok, "the .xml endpoint must yield an xxe candidate")

	soap, ok := byKey[ClassXXE+"|/soap/Service?wsdl"]
	require.True(t, ok, "the soap/?wsdl endpoint must yield an xxe candidate")
	assert.Contains(t, soap.Signal, "query=wsdl")
	assert.Contains(t, soap.Signal, "path-token=soap")

	// Negative: a benign path with substring look-alikes trips nothing.
	for _, c := range cands {
		assert.NotEqual(t, "/shipping/important/zip", c.Endpoint,
			"token look-alikes (shipping/important/zip) must not produce a candidate")
		assert.NotEqual(t, "/about", c.Endpoint, "a clean endpoint must not produce a candidate")
	}

	// A clean surface yields nothing.
	assert.Empty(t, InjectionConcernCandidates(recon.Surface{Endpoints: []string{"/", "/home", "/login"}}),
		"a clean surface must yield no candidates")
}

func TestInjectionConcernCandidates_XMLContentTypeHostSignal(t *testing.T) {
	surface := recon.Surface{
		Signals: map[string]recon.HostSignals{
			"api.example.com": {Headers: map[string]string{"Content-Type": "application/xml; charset=utf-8"}},
			"www.example.com": {Headers: map[string]string{"Content-Type": "text/html"}}, // must NOT trip
		},
	}
	cands := InjectionConcernCandidates(surface)
	require.Len(t, cands, 1, "only the XML host is an XXE candidate; the HTML host is not")
	assert.Equal(t, ClassXXE, cands[0].Class)
	assert.Equal(t, "api.example.com", cands[0].Endpoint)
	assert.Contains(t, cands[0].Signal, "content-type=application/xml")
}

// aboveFloor is the JSON the model returns to concede a concern. The echoed
// endpoint is the PROMPT form (value stripped) the model actually received.
func aboveFloor() llm.Response {
	return llm.Response{Text: `[{"id":0,"endpoint":"/exec?cmd","class":"command-injection","confidence":0.85,"rationale":"cmd parameter on an exec endpoint is a classic command-injection surface"}]`}
}

func cmdiSurface() recon.Surface {
	return recon.Surface{Endpoints: []string{"/exec?cmd=SENTINELVAL"}}
}

func TestConcern_AboveFloorRecorded(t *testing.T) {
	findings, err := SurfaceInjectionConcerns(context.Background(), llm.NewFake(aboveFloor()), cmdiSurface(), 0.5)
	require.NoError(t, err)
	require.Len(t, findings, 1)
	f := findings[0]
	assert.Equal(t, ClassCommandInjection, f.Class)
	assert.True(t, f.Unverified)
	assert.Equal(t, "concern", f.Verification)
	assert.Equal(t, "/exec?cmd=SENTINELVAL", f.Endpoint, "the finding keeps the full candidate endpoint")
	require.Len(t, f.Evidence, 1)
	assert.Contains(t, f.Evidence[0].Note, "signal: ")
	assert.Contains(t, f.Evidence[0].Note, "no active test performed")
}

func TestConcern_BelowFloorDropped(t *testing.T) {
	below := llm.NewFake(llm.Response{Text: `[{"id":0,"endpoint":"/exec?cmd=ls","class":"command-injection","confidence":0.2,"rationale":"weak"}]`})
	findings, err := SurfaceInjectionConcerns(context.Background(), below, cmdiSurface(), 0.5)
	require.NoError(t, err)
	assert.Empty(t, findings, "a below-floor confidence must drop the concern")
}

func TestConcern_ProviderErrorEmitsNothing(t *testing.T) {
	findings, err := SurfaceInjectionConcerns(context.Background(), errProvider{}, cmdiSurface(), 0.5)
	require.Error(t, err, "a provider error must be surfaced so the caller can warn")
	assert.Empty(t, findings, "a provider error must emit no concern")
}

func TestConcern_UnparseableReplyEmitsNothing(t *testing.T) {
	garbage := llm.NewFake(llm.Response{Text: "I cannot help with that."})
	findings, err := SurfaceInjectionConcerns(context.Background(), garbage, cmdiSurface(), 0.5)
	require.Error(t, err)
	assert.Empty(t, findings)
}

// TestConcern_NoSignalNoConcern: the LLM path cannot manufacture a concern for an
// endpoint that is not a candidate. A reply naming a non-candidate endpoint stores
// nothing; the real candidate, unaddressed, is dropped. An id that is spoofed onto
// a different endpoint is also rejected (the id match verifies endpoint/class).
func TestConcern_NoSignalNoConcern(t *testing.T) {
	reply := llm.NewFake(llm.Response{Text: `[{"endpoint":"/totally-different","class":"command-injection","confidence":0.99,"rationale":"made up"}]`})
	findings, err := SurfaceInjectionConcerns(context.Background(), reply, cmdiSurface(), 0.5)
	require.NoError(t, err)
	assert.Empty(t, findings, "a reply for a non-candidate endpoint must store nothing")

	// id 0 spoofed with a disagreeing endpoint must not attach to candidate 0.
	spoof := llm.NewFake(llm.Response{Text: `[{"id":0,"endpoint":"/totally-different","class":"command-injection","confidence":0.99,"rationale":"spoofed id"}]`})
	findings, err = SurfaceInjectionConcerns(context.Background(), spoof, cmdiSurface(), 0.5)
	require.NoError(t, err)
	assert.Empty(t, findings, "an id spoofed onto a different endpoint must store nothing")
}

// TestConcern_PromptStripsQueryValues: the one-shot prompt shows param NAMES only;
// an attacker-controlled query value must never be sent to the provider.
func TestConcern_PromptStripsQueryValues(t *testing.T) {
	msgs := concernPrompt(InjectionConcernCandidates(cmdiSurface()))
	require.Len(t, msgs, 1)
	assert.Contains(t, msgs[0].Text, "/exec?cmd", "the prompt carries the path and param name")
	assert.NotContains(t, msgs[0].Text, "SENTINELVAL", "the prompt must strip the query value")
}

func TestConcern_CleanSurfaceMakesNoCall(t *testing.T) {
	fake := llm.NewFake() // empty script: any Chat call would error (exhausted)
	findings, err := SurfaceInjectionConcerns(context.Background(), fake, recon.Surface{Endpoints: []string{"/home"}}, 0.5)
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.Empty(t, fake.Calls, "a clean surface must make NO provider call")
}
