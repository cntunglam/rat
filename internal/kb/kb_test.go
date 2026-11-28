package kb

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestOpenMemory_SeedsTables(t *testing.T) {
	k, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	sigs, err := k.Signatures()
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) == 0 {
		t.Fatal("no signatures seeded")
	}
	found := false
	for _, s := range sigs {
		if s.Tech == "php" && s.Source == "cookie" && s.MatchValue == "PHPSESSID" {
			found = true
		}
	}
	if !found {
		t.Fatalf("php PHPSESSID cookie signature missing: %+v", sigs)
	}
}

func TestNucleiTags_MapsTechToTags(t *testing.T) {
	k, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	tags, err := k.NucleiTags([]string{"wordpress"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tg := range tags {
		if tg == "wordpress" {
			return
		}
	}
	t.Fatalf("wordpress tag missing: %v", tags)
}

func TestChecks_ReturnsStackChecksForTech(t *testing.T) {
	k, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	cs, err := k.Checks([]string{"spring"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.CheckID == "spring-actuator-env" {
			return
		}
	}
	t.Fatalf("spring-actuator-env missing: %+v", cs)
}

func TestOpen_BuildsFileAndReopens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "patterns.db")
	k, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := k.Signatures()
	if err != nil || len(first) == 0 {
		t.Fatalf("first: %v %d", err, len(first))
	}
	k.Close()
	k2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Close()
	second, err := k2.Signatures()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("reopen differs: %d vs %d rows", len(first), len(second))
	}
}

func TestChecks_IncludesGenericAndExcludesUnrelated(t *testing.T) {
	k, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	cs, err := k.Checks([]string{"spring"})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, c := range cs {
		ids[c.CheckID] = true
	}
	for _, want := range []string{"spring-actuator-env", "git-exposed", "env-exposed"} {
		if !ids[want] {
			t.Errorf("missing %s: %+v", want, cs)
		}
	}
	for _, bad := range []string{"django-debug", "php-lfi"} {
		if ids[bad] {
			t.Errorf("unrelated check %s returned", bad)
		}
	}
}

func TestNucleiTags_EmptyAndUnknown(t *testing.T) {
	k, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	for _, in := range [][]string{nil, {"no-such-tech"}} {
		tags, err := k.NucleiTags(in)
		if err != nil {
			t.Fatal(err)
		}
		if len(tags) != 0 {
			t.Errorf("NucleiTags(%v) = %v, want empty", in, tags)
		}
	}
}

func TestOpen_RebuildsWhenSeedHashChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "patterns.db")
	k, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a stale DB built from an older seed, with a junk row.
	if _, err := k.db.Exec(`UPDATE kb_meta SET value='stale' WHERE key='seed_sha256'`); err != nil {
		t.Fatal(err)
	}
	if _, err := k.db.Exec(`INSERT INTO tech_signatures (tech,category,source,match_type,match_value) VALUES ('junk','x','body','contains','x')`); err != nil {
		t.Fatal(err)
	}
	k.Close()
	k2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Close()
	sigs, _ := k2.Signatures()
	for _, s := range sigs {
		if s.Tech == "junk" {
			t.Fatal("stale DB was not rebuilt")
		}
	}
	if len(sigs) == 0 {
		t.Fatal("rebuilt DB empty")
	}
}

func TestExcludePeerTags_RulesOutConfidentPeers(t *testing.T) {
	k, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	got, err := k.ExcludePeerTags([]string{"wordpress"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, g := range got {
		set[g] = true
	}
	for _, want := range []string{"drupal", "joomla", "magento"} {
		if !set[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	for _, bad := range []string{"wordpress", "wp-plugin", "php"} {
		if set[bad] {
			t.Errorf("must not exclude %s: %v", bad, got)
		}
	}
	got, _ = k.ExcludePeerTags([]string{"php"}, nil)
	if len(got) == 0 || got[0] == "php" {
		t.Errorf("php peers: %v", got)
	}
	if g, err := k.ExcludePeerTags(nil, nil); err != nil || g != nil {
		t.Errorf("nil: %v %v", g, err)
	}
	if g, _ := k.ExcludePeerTags([]string{"nginx"}, nil); g != nil {
		t.Errorf("ungrouped should exclude nothing: %v", g)
	}
	var nk *KB
	if g, err := nk.ExcludePeerTags([]string{"php"}, nil); err != nil || g != nil {
		t.Errorf("nil kb: %v %v", g, err)
	}
}

func TestExcludePeerTags_ProtectedWeakPeerNotExcluded(t *testing.T) {
	k, err := OpenMemory()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	got, err := k.ExcludePeerTags([]string{"wordpress"}, []string{"wordpress", "drupal"})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range got {
		if g == "drupal" {
			t.Errorf("weakly-detected drupal excluded: %v", got)
		}
	}
	if len(got) == 0 {
		t.Errorf("other peers should still be excluded")
	}
}
