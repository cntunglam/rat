package netscan

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeDoer is a stub HTTPDoer. It records the request URL and returns a canned
// response/error so CTSubdomains can be exercised with no network.
type fakeDoer struct {
	resp   *http.Response
	err    error
	gotURL string
}

func (f *fakeDoer) Do(req *http.Request) (*http.Response, error) {
	f.gotURL = req.URL.String()
	return f.resp, f.err
}

// okResp builds a 200 response whose body is body.
func okResp(body string) *http.Response {
	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestCTSubdomains_ParsesNameValues(t *testing.T) {
	body := `[{"name_value":"*.ex.com"},{"name_value":"a.ex.com\nb.ex.com"},{"name_value":"ex.com"}]`
	doer := &fakeDoer{resp: okResp(body)}

	got, err := CTSubdomains(context.Background(), doer, "ex.com")
	require.NoError(t, err)
	assert.Equal(t, []string{"a.ex.com", "b.ex.com", "ex.com"}, got)
}

func TestCTSubdomains_FiltersOtherDomains(t *testing.T) {
	body := `[{"name_value":"evil.com"},{"name_value":"notex.com.evil.com"},{"name_value":"x.ex.com"}]`
	doer := &fakeDoer{resp: okResp(body)}

	got, err := CTSubdomains(context.Background(), doer, "ex.com")
	require.NoError(t, err)
	assert.Equal(t, []string{"x.ex.com"}, got)
}

func TestCTSubdomains_HandlesHTTPError(t *testing.T) {
	doer := &fakeDoer{err: errors.New("transport boom")}

	got, err := CTSubdomains(context.Background(), doer, "ex.com")
	require.Error(t, err)
	assert.Nil(t, got)
}

func TestCTSubdomains_HandlesNon200(t *testing.T) {
	doer := &fakeDoer{resp: &http.Response{
		StatusCode: 500,
		Body:       io.NopCloser(strings.NewReader("")),
	}}

	got, err := CTSubdomains(context.Background(), doer, "ex.com")
	require.Error(t, err)
	assert.Nil(t, got)
}

func TestCTSubdomains_HandlesBadJSON(t *testing.T) {
	doer := &fakeDoer{resp: okResp("not json")}

	got, err := CTSubdomains(context.Background(), doer, "ex.com")
	require.Error(t, err)
	assert.Nil(t, got)
}

func TestCTSubdomains_QueriesCorrectURL(t *testing.T) {
	doer := &fakeDoer{resp: okResp("[]")}

	_, err := CTSubdomains(context.Background(), doer, "ex.com")
	require.NoError(t, err)
	assert.Contains(t, doer.gotURL, "crt.sh")
	assert.Contains(t, doer.gotURL, "output=json")
	assert.Contains(t, doer.gotURL, "ex.com")
}
