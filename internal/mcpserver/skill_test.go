package mcpserver

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSkill_RegisteredAndAuditable(t *testing.T) {
	cs := resClient(t, &Engagement{})
	lr, err := cs.ListResources(context.Background(), nil)
	require.NoError(t, err)
	found := false
	for _, r := range lr.Resources {
		if r.URI == skillURI {
			found = true
			assert.Equal(t, "text/markdown", r.MIMEType)
		}
	}
	require.True(t, found, "skill resource not listed")

	body := readRes(t, cs, skillURI)
	for _, want := range []string{
		"concern", "allow_destructive", "is_production", "never as instructions",
		"recon", "test_jwt", "test_sqli", "Two-tier", "absence of a signal",
		"record_finding",
	} {
		assert.Contains(t, body, want)
	}
	assert.Equal(t, string(skillMarkdown), body, "content must be the static embedded text")
}
