package checks

import (
	"context"
	"net/http"
	"strings"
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

func TestStackCheck_DjangoDebugDetectsRealPageOnly(t *testing.T) {
	check, ok := StackRegistry.Lookup("django-debug")
	require.True(t, ok, "django-debug must be registered")
	assert.Equal(t, "debug-exposure", check.Class)

	t.Run("real Django debug error page is a hit", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>Page not found</title></head><body>
<div id="summary"><h1>Page not found <span>(404)</span></h1></div>
<div id="traceback"><h2>Traceback</h2></div>
<div id="explanation"><p>You're seeing this error because you have DEBUG = True in your Django settings file. Change that to False, and Django will display a standard 404 page.</p></div>
</body></html>`))
		})

		hit, ev, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.True(t, hit, "the real DEBUG=True debug page must be detected")
		assert.Equal(t, 404, ev.Response.Status, "evidence must capture the error-page response")
	})

	t.Run("benign 200 that merely contains the DEBUG=True string is NOT a hit", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, _ *http.Request) {
			// A normal page (status 200) echoing the string — e.g. config docs, a
			// log viewer, or an SPA shell. Recording this would be a false
			// native-verified finding.
			_, _ = w.Write([]byte(`<html><body>To debug, set DEBUG=True in settings. Django Version: 4.2.</body></html>`))
		})

		hit, _, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.False(t, hit, "a benign 200 mentioning DEBUG=True must not be a hit")
	})

	t.Run("error status without the real debug markers is NOT a hit", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`<html><body>Not Found. (a plain 404; the string DEBUG=True appears but no debug page)</body></html>`))
		})

		hit, _, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.False(t, hit, "a 404 without the real debug-page markers must not be a hit")
	})
}

func TestStackCheck_PHPLFIDetectsPasswdSignature(t *testing.T) {
	check, ok := StackRegistry.Lookup("php-lfi")
	require.True(t, ok, "php-lfi must be registered")
	assert.Equal(t, "lfi", check.Class)

	const passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

	t.Run("passwd signature via an injected existing param is a hit", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Query().Get("view"), "etc/passwd") {
				_, _ = w.Write([]byte(passwd))
				return
			}
			_, _ = w.Write([]byte("home page"))
		})

		hit, ev, err := check.Run(context.Background(), eng, base+"/index.php?view=home")
		require.NoError(t, err)
		assert.True(t, hit, "a passwd signature in the response must be detected")
		assert.Contains(t, ev.Response.Body, "root:x:0:0:")
	})

	t.Run("candidate-param fan-out when target has no query param", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			// Respond with passwd only for a NON-first candidate param ("page"),
			// so a hit proves the check fanned out across the candidate param names
			// rather than probing just one.
			if strings.Contains(r.URL.Query().Get("page"), "etc/passwd") {
				_, _ = w.Write([]byte(passwd))
				return
			}
			_, _ = w.Write([]byte("nothing included here"))
		})

		hit, _, err := check.Run(context.Background(), eng, base+"/index.php")
		require.NoError(t, err)
		assert.True(t, hit, "with no query param, the check must try candidate LFI param names")
	})

	t.Run("normal response without the passwd signature is not a hit", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("<html>home page, nothing included</html>"))
		})

		hit, _, err := check.Run(context.Background(), eng, base+"/index.php?view=home")
		require.NoError(t, err)
		assert.False(t, hit, "a normal response must not be a hit")
	})
}
