package techfp

import "testing"

func TestMergeDetected_ExtraServerGoesToOther(t *testing.T) {
	out := MergeDetected(map[string]TechProfile{
		"a.test": {Host: "a.test", Server: "nginx", Confidence: map[string]int{"nginx": 90}},
	}, map[string][]string{"a.test": {"apache"}})
	p := out["a.test"]
	if p.Server != "nginx" || !has(p.Other, "apache") {
		t.Errorf("got %+v", p)
	}
}

func TestMergeDetected_AddsTechsAndRaisesConfidence(t *testing.T) {
	profiles := map[string]TechProfile{
		"a.test": {Host: "a.test", Server: "nginx", Frameworks: []string{"django"},
			Confidence: map[string]int{"nginx": 95, "django": 40}},
	}
	out := MergeDetected(profiles, map[string][]string{
		"a.test": {"Nginx", "Django", "php", "WordPress", "jQuery", "weirdtool"},
		"b.test": {"apache"},
	})
	p := out["a.test"]
	if p.Server != "nginx" {
		t.Errorf("server = %q", p.Server)
	}
	if p.Confidence["nginx"] < 95 {
		t.Errorf("nginx confidence lowered: %d", p.Confidence["nginx"])
	}
	if p.Confidence["django"] <= 40 {
		t.Errorf("django confidence not raised: %d", p.Confidence["django"])
	}
	if len(p.Frameworks) != 1 || p.Frameworks[0] != "django" {
		t.Errorf("frameworks = %v", p.Frameworks)
	}
	if !has(p.BackendLangs, "php") || !has(p.CMS, "wordpress") || !has(p.JSLibs, "jquery") {
		t.Errorf("bucketing wrong: %+v", p)
	}
	if !has(p.Techs(), "weirdtool") {
		t.Errorf("unknown tech not recorded: %v", p.Techs())
	}
	if p.Confidence["php"] <= 0 {
		t.Errorf("php confidence unset")
	}
	b := out["b.test"]
	if b.Server != "apache" || b.Host != "b.test" {
		t.Errorf("new profile = %+v", b)
	}
	if profiles["a.test"].Confidence["django"] != 40 {
		t.Errorf("input mutated")
	}
}
