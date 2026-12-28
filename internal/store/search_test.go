package store

import (
	"slices"
	"testing"
)

// The keys are the cursors of the pages: their order is that of the queries.
func TestKeys(t *testing.T) {
	m := Match{Project: "p", Target: "t", Ecosystem: "e", Component: "c", Version: "v"}
	if k := (ComponentMatch{Match: m}).Key(); !slices.Equal(k, []string{"p", "t", "e", "c", "v"}) {
		t.Errorf("%q", k)
	}
	if k := (VulnerabilityMatch{Match: m, ID: "id"}).Key(); !slices.Equal(k, []string{"p", "t", "id", "e", "c", "v"}) {
		t.Errorf("%q", k)
	}
}
