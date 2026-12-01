package browserrecon

import (
	"net/http"
	"testing"

	"github.com/go-rod/rod/lib/proto"
)

func TestCDPSameSite_Mapping(t *testing.T) {
	cases := []struct {
		in   proto.NetworkCookieSameSite
		want http.SameSite
	}{
		{proto.NetworkCookieSameSiteStrict, http.SameSiteStrictMode},
		{proto.NetworkCookieSameSiteLax, http.SameSiteLaxMode},
		{proto.NetworkCookieSameSiteNone, http.SameSiteNoneMode},
		{"", http.SameSiteDefaultMode},
	}
	for _, tc := range cases {
		if got := cdpSameSite(tc.in); got != tc.want {
			t.Errorf("cdpSameSite(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
