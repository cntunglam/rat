package netscan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// HTTPDoer is the minimal HTTP client CTSubdomains needs. Both *http.Client and
// a test stub satisfy it, so production passes a real client (with a timeout)
// while tests inject a canned response with no network.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// CTSubdomains queries the crt.sh certificate-transparency log for certificates
// issued under domain and returns the distinct hostnames at or below domain,
// sorted. This talks to a THIRD-PARTY service (crt.sh), not the target, so it
// takes an injectable doer rather than the target-scoped httpengine.
//
// It is best-effort: any transport, status, or parse problem returns a non-nil
// error so the caller can skip CT. It never panics.
func CTSubdomains(ctx context.Context, doer HTTPDoer, domain string) ([]string, error) {
	// url.Values encodes the "%." wildcard prefix to "%25.", giving the crt.sh
	// query q=%25.<domain>&output=json without any double-encoding.
	q := url.Values{"q": {"%." + domain}, "output": {"json"}}
	endpoint := "https://crt.sh/?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}

	resp, err := doer.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh: status %d", resp.StatusCode)
	}

	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}

	suffix := "." + domain
	seen := make(map[string]struct{})
	for _, e := range entries {
		// A single name_value may carry several newline-separated names.
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.TrimSpace(name)
			name = strings.TrimPrefix(name, "*.") // drop a wildcard label
			name = strings.ToLower(name)
			if name == domain || strings.HasSuffix(name, suffix) {
				seen[name] = struct{}{}
			}
		}
	}

	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}
