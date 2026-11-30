package agent

import (
	"encoding/json"
	"testing"
)

func TestResolveURL(t *testing.T) {
	a := &Agent{targets: []string{"http://localhost:3000"}}
	cases := []struct{ in, want string }{
		{"/rest/admin", "http://localhost:3000/rest/admin"},
		{"/rest/user/whoami?x=1", "http://localhost:3000/rest/user/whoami?x=1"},
		{"/#/login", "http://localhost:3000/#/login"},
		{"http://localhost:3000/rest/admin", "http://localhost:3000/rest/admin"}, // absolute: unchanged
		{"https://evil.example/x", "https://evil.example/x"},                     // other host: unchanged (policy still rejects)
		{"", ""},
	}
	for _, c := range cases {
		if got := a.resolveURL(c.in); got != c.want {
			t.Errorf("resolveURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestResolveURL_SchemelessTarget(t *testing.T) {
	a := &Agent{targets: []string{"localhost:3000"}}
	if got := a.resolveURL("/rest/admin"); got != "http://localhost:3000/rest/admin" {
		t.Errorf("schemeless target: got %q", got)
	}
}

func TestResolveURL_NoTarget(t *testing.T) {
	a := &Agent{} // no targets configured
	if got := a.resolveURL("/rest/admin"); got != "/rest/admin" {
		t.Errorf("no target: got %q, want the raw value back", got)
	}
}

func TestResolveToolURLs(t *testing.T) {
	a := &Agent{targets: []string{"http://localhost:3000"}}

	// hostless "url" resolved; sibling fields preserved.
	var m map[string]any
	_ = json.Unmarshal(a.resolveToolURLs(json.RawMessage(`{"url":"/rest/admin","param":"q"}`)), &m)
	if m["url"] != "http://localhost:3000/rest/admin" {
		t.Errorf("url not resolved: %v", m["url"])
	}
	if m["param"] != "q" {
		t.Errorf("sibling param clobbered: %v", m["param"])
	}

	// hostless "target" resolved too.
	_ = json.Unmarshal(a.resolveToolURLs(json.RawMessage(`{"target":"/rest/admin"}`)), &m)
	if m["target"] != "http://localhost:3000/rest/admin" {
		t.Errorf("target not resolved: %v", m["target"])
	}

	// absolute url: returned byte-identical (no re-marshal).
	in := json.RawMessage(`{"url":"http://localhost:3000/x"}`)
	if out := a.resolveToolURLs(in); string(out) != string(in) {
		t.Errorf("absolute url must be byte-identical, got %s", out)
	}

	// no url/target key: byte-identical passthrough.
	none := json.RawMessage(`{"host":"x"}`)
	if out := a.resolveToolURLs(none); string(out) != string(none) {
		t.Errorf("non-url args must be untouched, got %s", out)
	}
}
