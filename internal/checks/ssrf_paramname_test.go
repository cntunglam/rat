package checks

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Real-world field names must be recognised, while ordinary names must not — the
// exact-match list alone missed imageUrl/webhookUrl/redirectUri, which are the
// shapes modern APIs actually use for server-side fetches.
func TestSSRFParamNames_RealWorldShapes(t *testing.T) {
	for _, name := range []string{
		"url", "uri", "imageUrl", "image_url", "callbackUrl", "callback_url",
		"webhookUrl", "redirectUri", "redirect_url", "avatarURL", "feedUrl",
		"banner_url", "photoUrl", "targetUrl", "callback", "webhook",
	} {
		assert.True(t, SSRFParamNames(name), "%q must be recognised as URL-ish", name)
	}
	for _, name := range []string{
		"username", "hashtag", "filepath", "hostname", "id", "q", "page",
		"link", "urls", "", "  ",
	} {
		assert.False(t, SSRFParamNames(name), "%q must NOT be treated as URL-ish", name)
	}
}
