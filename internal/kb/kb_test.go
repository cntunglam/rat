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
