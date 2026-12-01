package browserrecon

import (
	"net/http"

	"github.com/go-rod/rod/lib/proto"
)

// cdpSameSite maps a CDP cookie SameSite value onto net/http's SameSite.
// An empty value (attribute not set) maps to SameSiteDefaultMode.
func cdpSameSite(s proto.NetworkCookieSameSite) http.SameSite {
	switch s {
	case proto.NetworkCookieSameSiteStrict:
		return http.SameSiteStrictMode
	case proto.NetworkCookieSameSiteLax:
		return http.SameSiteLaxMode
	case proto.NetworkCookieSameSiteNone:
		return http.SameSiteNoneMode
	default:
		return http.SameSiteDefaultMode
	}
}
