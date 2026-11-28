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

// C1 regression: the env/git/spring marker checks must NOT fire a (often
// critical) native-verified finding on an HTML 200 shell or a soft-404 catch-all
// host, where reflected page content can contain a marker token. A real,
// text/plain secrets file / git config still hits.
func TestStackCheck_MarkerChecksRejectHTMLAndSoft404(t *testing.T) {
	t.Run("env-exposed: HTML 200 with a content= line is NOT a hit", func(t *testing.T) {
		// The body is served text/html but, reflected into the page, carries
		// lines that WOULD satisfy the marker (a content= line plus KEY=value
		// lines). Only the Content-Type guard stops the hit, so this pins that
		// guard specifically (not the soft-404 or marker-tightening guards).
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.env" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(200)
				_, _ = w.Write([]byte("<!DOCTYPE html><html><head>\ncontent=\"spa-shell\"\nAPP_KEY=reflected\nDATABASE_URL=echoed\n</head><body>app</body></html>"))
				return
			}
			w.WriteHeader(404)
		})
		check, _ := StackRegistry.Lookup("env-exposed")
		hit, _, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.False(t, hit, "an HTML 200 with a content= line must not satisfy env-exposed")
	})

	t.Run("git-exposed: HTML 200 containing [core]/repositoryformatversion is NOT a hit", func(t *testing.T) {
		eng, base := engineFor(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.git/config" {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(200)
				_, _ = w.Write([]byte(`<html><body>docs: a [core] section has repositoryformatversion = 0</body></html>`))
				return
			}
			w.WriteHeader(404)
		})
		check, _ := StackRegistry.Lookup("git-exposed")
		hit, _, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.False(t, hit, "an HTML 200 echoing git-config tokens must not satisfy git-exposed")
	})

	t.Run("soft-404 host (200 on any path) is NOT a hit for any marker check", func(t *testing.T) {
		// Catch-all: every path answers 200 text/plain, even with valid markers in
		// the body. Only the soft-404 canary can explain the no-hit here.
		eng, base := engineFor(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("[core]\nrepositoryformatversion = 0\nAPP_KEY=abc\nDB_PASSWORD=xyz\npropertySources activeProfiles\n"))
		})
		for _, id := range []string{"env-exposed", "git-exposed", "spring-actuator-env"} {
			check, _ := StackRegistry.Lookup(id)
			hit, _, err := check.Run(context.Background(), eng, base)
			require.NoError(t, err)
			assert.Falsef(t, hit, "%s must not fire against a soft-404 catch-all host", id)
		}
	})
}

// C1: the real-positive cases must still hit when the secrets file / git config
// is served text/plain with structured content, and single-token or
// single-section bodies must not.
func TestStackCheck_MarkerChecksRealPositivesAndTightening(t *testing.T) {
	plainServer := func(path, body string) (func(http.ResponseWriter, *http.Request)) {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path {
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(200)
				_, _ = w.Write([]byte(body))
				return
			}
			w.WriteHeader(404)
		}
	}

	t.Run("text/plain .env with multiple KEY=value lines is a hit", func(t *testing.T) {
		eng, base := engineFor(t, plainServer("/.env", "APP_KEY=base64:abcdef\nDATABASE_URL=mysql://u:p@h/db\nDEBUG=0\n"))
		check, _ := StackRegistry.Lookup("env-exposed")
		hit, ev, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.True(t, hit, "a structured text/plain .env must be detected")
		assert.Equal(t, 200, ev.Response.Status)
		assert.Contains(t, ev.Request.URL, "/.env")
	})

	t.Run("text/plain .env with a single bland ident= line is NOT a hit", func(t *testing.T) {
		eng, base := engineFor(t, plainServer("/.env", "content=home\n"))
		check, _ := StackRegistry.Lookup("env-exposed")
		hit, _, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.False(t, hit, "a single non-secret ident= line must not satisfy env-exposed")
	})

	t.Run("text/plain .git/config with [core] AND repositoryformatversion is a hit", func(t *testing.T) {
		eng, base := engineFor(t, plainServer("/.git/config", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"))
		check, _ := StackRegistry.Lookup("git-exposed")
		hit, ev, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.True(t, hit, "a real text/plain git config must be detected")
		assert.Contains(t, ev.Response.Body, "repositoryformatversion")
	})

	t.Run("text/plain body with [core] but no repositoryformatversion is NOT a hit", func(t *testing.T) {
		eng, base := engineFor(t, plainServer("/.git/config", "[core]\n\tsomething = else\n"))
		check, _ := StackRegistry.Lookup("git-exposed")
		hit, _, err := check.Run(context.Background(), eng, base)
		require.NoError(t, err)
		assert.False(t, hit, "the [core] header alone must not satisfy git-exposed")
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
