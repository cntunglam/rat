package techfp

import (
	"testing"

	"github.com/lamcao/aipentest/internal/kb"
	"github.com/lamcao/aipentest/internal/recon"
)

func openKB(t *testing.T) *kb.KB {
	t.Helper()
	k, err := kb.OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Close() })
	return k
}

func has(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestDetect_IdentifiesStackFromSignals(t *testing.T) {
	sig := map[string]recon.HostSignals{"a.example": {
		Headers: map[string]string{"server": "nginx"},
		Cookies: []string{"PHPSESSID"},
		Metas:   []string{"WordPress 6.4"},
	}}
	got, err := Detect(sig, openKB(t))
	if err != nil {
		t.Fatal(err)
	}
	p := got["a.example"]
	if p.Host != "a.example" || p.Server != "nginx" {
		t.Fatalf("host/server: %+v", p)
	}
	if !has(p.BackendLangs, "php") || !has(p.CMS, "wordpress") {
		t.Fatalf("buckets: %+v", p)
	}
	if p.Confidence["php"] <= 0 || p.Confidence["wordpress"] <= 0 || p.Confidence["nginx"] <= 0 {
		t.Fatalf("confidence: %+v", p.Confidence)
	}
	if !has(p.Techs(), "wordpress") || !has(p.Techs(), "nginx") {
		t.Fatalf("techs: %v", p.Techs())
	}
}

func TestDetect_PerHostProfiles(t *testing.T) {
	sig := map[string]recon.HostSignals{
		"a": {Headers: map[string]string{"Server": "nginx"}},
		"b": {Headers: map[string]string{"Server": "Apache/2.4"}, Cookies: []string{"JSESSIONID"}},
	}
	got, err := Detect(sig, openKB(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["a"].Server != "nginx" || got["b"].Server != "apache" {
		t.Fatalf("profiles: %+v", got)
	}
	if has(got["a"].BackendLangs, "java") || !has(got["b"].BackendLangs, "java") {
		t.Fatalf("langs: %+v", got)
	}
}

func TestDetect_EmptySignalsEmptyProfile(t *testing.T) {
	got, err := Detect(map[string]recon.HostSignals{"h": {}}, openKB(t))
	if err != nil {
		t.Fatal(err)
	}
	p, ok := got["h"]
	if !ok || p.Server != "" || len(p.Techs()) != 0 {
		t.Fatalf("want empty profile, got %+v ok=%v", p, ok)
	}
	if g, err := Detect(nil, openKB(t)); err != nil || len(g) != 0 {
		t.Fatalf("nil: %v %v", g, err)
	}
}

func TestDetect_SpringAndDjangoFromCapturedSignals(t *testing.T) {
	got, err := Detect(map[string]recon.HostSignals{
		"s": {ProbePaths: []string{"/actuator/health"}},
		"d": {Cookies: []string{"csrftoken"}},
	}, openKB(t))
	if err != nil {
		t.Fatal(err)
	}
	if !has(got["s"].Frameworks, "spring") || !has(got["d"].Frameworks, "django") {
		t.Fatalf("spring/django not detected: %+v", got)
	}
}

func TestMatchText_MalformedRegexNoPanic(t *testing.T) {
	for i := 0; i < 2; i++ { // second pass exercises the cached failure
		if matchText("regex", "(", "anything") {
			t.Fatal("malformed regex must not match")
		}
	}
	if !matchText("regex", "ng.nx", "NGINX") {
		t.Fatal("valid regex should match case-insensitively")
	}
}

func TestDetect_Soft404IgnoresPathSignals(t *testing.T) {
	paths := []string{"/wp-login.php", "/actuator/health"}
	got, err := Detect(map[string]recon.HostSignals{
		"soft":  {ProbePaths: paths, Soft404: true},
		"clean": {ProbePaths: paths},
	}, openKB(t))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got["soft"].Techs()); n != 0 {
		t.Fatalf("soft404 host got path detections: %+v", got["soft"])
	}
	if !has(got["clean"].CMS, "wordpress") || !has(got["clean"].Frameworks, "spring") {
		t.Fatalf("clean host: %+v", got["clean"])
	}
}
