package checks

import (
	"context"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStackCheck_GitExposedDetectsAndEvidences(t *testing.T) {
	check, ok := StackRegistry.Lookup("git-exposed")
	require.True(t, ok, "git-exposed must be registered")
	assert.Equal(t, "exposed-vcs", check.Class)

	t.Run("exposed .git/config is a hit with evidence", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.git/config" {
				w.WriteHeader(200)
				_, _ = w.Write([]byte("[core]\n\trepositoryformatversion = 0\n\tbare = false\n"))
				return
			}
			w.WriteHeader(404)
		})

		hit, ev, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.True(t, hit, "a 200 git config must be detected")
		assert.Equal(t, 200, ev.Response.Status, "evidence must capture the response")
		assert.Contains(t, ev.Request.URL, "/.git/config", "evidence must reference the probed path")
		assert.Contains(t, ev.Response.Body, "repositoryformatversion")
	})

	t.Run("404 is not a hit", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(404)
		})

		hit, _, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.False(t, hit, "a 404 must not be a hit")
	})
}
