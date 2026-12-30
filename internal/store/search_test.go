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
	if k := (CryptoMatch{Match: m, Type: "a", Name: "n", Algorithm: "x", Quantum: "q", Fingerprint: "f", Library: "l", LibraryVersion: "1"}).Key(); !slices.Equal(k, []string{"p", "t", "a", "n", "x", "q", "f", "c", "v", "l", "1"}) {
		t.Errorf("%q", k)
	}
}
