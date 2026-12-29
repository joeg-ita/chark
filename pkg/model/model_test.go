package model

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func comp(name, version string, locs ...string) *Component {
	return &Component{Name: name, Version: version, Ecosystem: "npm", Locations: locs, FoundBy: "test"}
}

func TestComponentID(t *testing.T) {
	base := ComponentID(comp("a", "1", "x"))
	if base != ComponentID(comp("a", "1", "x")) {
		t.Error("the ID is not stable")
	}
	purl := comp("a", "1", "x")
	purl.PURL = "pkg:npm/a@1"
	other := comp("a", "1", "x")
	other.FoundBy = "another"
	seen := map[string]bool{base: true}
	for _, c := range []*Component{comp("b", "1", "x"), comp("a", "2", "x"), comp("a", "1", "y"), comp("a", "1"), purl, other} {
		id := ComponentID(c)
		if seen[id] {
			t.Errorf("ID collision for %+v", c)
		}
		seen[id] = true
	}
}

func TestPartial(t *testing.T) {
	var p Partial
	a := p.AddComponent(comp("a", "1", "x"))
	b := p.AddComponent(&Component{ID: "fixed", Name: "b"})
	p.Relate(a.ID, b.ID, RelDependsOn)
	if a.ID != ComponentID(a) || b.ID != "fixed" || len(p.Components) != 2 {
		t.Errorf("components = %+v", p.Components)
	}
	if !slices.Equal(p.Relationships, []Relationship{{From: a.ID, To: "fixed", Type: RelDependsOn}}) {
		t.Errorf("relationships = %v", p.Relationships)
	}
}

func TestMergeUnitesLocations(t *testing.T) {
	s := New()
	s.Merge(nil)
	s.Merge(&Partial{Components: []*Component{{ID: "a", Locations: []string{"x"}}}})
	s.Merge(&Partial{
		Components:    []*Component{{ID: "a", Locations: []string{"x", "y"}}, {ID: "b"}},
		CryptoAssets:  []*CryptoAsset{{ID: "k"}},
		Relationships: []Relationship{{From: "a", To: "b", Type: RelContains}},
	})
	if len(s.Components) != 2 || !slices.Equal(s.Component("a").Locations, []string{"x", "y"}) {
		t.Errorf("components = %+v", s.Components)
	}
	if s.Component("b") == nil || s.Component("missing") != nil {
		t.Error("lookup by ID")
	}
	if len(s.CryptoAssets) != 1 || len(s.Relationships) != 1 {
		t.Errorf("assets %v, relationships %v", s.CryptoAssets, s.Relationships)
	}
}

// The result does not depend on which file was read first.
func TestMergeAssetsInAnyOrder(t *testing.T) {
	one, two := 1, 2
	all := []func() *CryptoAsset{
		func() *CryptoAsset { return &CryptoAsset{ID: "k", Name: "AES", Algorithm: &Algorithm{Primitive: "ae"}} },
		func() *CryptoAsset {
			return &CryptoAsset{ID: "k", Name: "AES", OID: "1.2", Algorithm: &Algorithm{Primitive: "ae", Mode: "gcm", QuantumLevel: &two}, Properties: map[string]string{"a": "y"}}
		},
		func() *CryptoAsset {
			return &CryptoAsset{ID: "k", Name: "AES", Material: &Material{Format: "PKCS#8", Encrypted: true, Size: 1}, Algorithm: &Algorithm{QuantumLevel: &one}, Properties: map[string]string{"a": "x", "b": "z"}}
		},
		func() *CryptoAsset {
			return &CryptoAsset{ID: "k", Name: "AES", Material: &Material{Size: 2}, Certificate: &Certificate{Signature: "s"}}
		},
	}
	var want string
	for _, order := range [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 0, 3, 1}, {1, 3, 0, 2}} {
		s := New()
		for _, i := range order {
			s.Merge(&Partial{CryptoAssets: []*CryptoAsset{all[i]()}})
		}
		b, err := json.Marshal(s.CryptoAssets)
		if err != nil {
			t.Fatal(err)
		}
		if want == "" {
			want = string(b)
		}
		if string(b) != want || !strings.Contains(want, `"oid":"1.2"`) || !strings.Contains(want, `"quantumLevel":1`) {
			t.Errorf("order %v:\n%s\n%s", order, b, want)
		}
	}
	shared := &Algorithm{Primitive: "ae"}
	s := New()
	s.Merge(&Partial{CryptoAssets: []*CryptoAsset{{ID: "k", Algorithm: shared}, all[1]()}})
	if shared.Mode != "" {
		t.Error("a shared description was changed")
	}
}

func TestConcurrentMergeAndWarn(t *testing.T) {
	s := New()
	var wg sync.WaitGroup
	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.Merge(&Partial{Components: []*Component{{ID: fmt.Sprint(i % 10), Locations: []string{fmt.Sprint(i)}}}})
			s.Warn("p", "loc", "msg")
		}()
	}
	wg.Wait()
	if len(s.Components) != 10 || len(s.Metadata.Warnings) != 50 {
		t.Errorf("%d components, %d warnings", len(s.Components), len(s.Metadata.Warnings))
	}
}

func TestNormalize(t *testing.T) {
	s := New()
	s.Components = []*Component{
		{ID: "4", Locations: []string{"b"}},
		{ID: "3", PURL: "p2", Locations: []string{"a"}},
		{ID: "2", PURL: "p1", Locations: []string{"a", "0"}},
		{ID: "1", PURL: "p1", Locations: []string{"a"}},
		{ID: "0"},
	}
	r := Relationship{From: "2", To: "1", Type: RelContains}
	s.Relationships = []Relationship{r, {From: "1", To: "1", Type: RelContains}, r, {From: "1", To: "2", Type: RelContains}}
	s.Warn("p", "z", "m")
	s.Warn("p", "a", "m")
	// "2" is also in "0", which comes before "a" wherever it was found first. Doing it again
	// changes nothing.
	for range 2 {
		s.Normalize()
		var ids []string
		for _, c := range s.Components {
			ids = append(ids, c.ID)
		}
		if !slices.Equal(ids, []string{"0", "2", "1", "3", "4"}) {
			t.Errorf("order = %v", ids)
		}
	}
	if !slices.Equal(s.Component("2").Locations, []string{"0", "a"}) {
		t.Errorf("locations = %v", s.Component("2").Locations)
	}
	if !slices.Equal(s.Relationships, []Relationship{{From: "1", To: "2", Type: RelContains}, r}) {
		t.Errorf("relationships = %v", s.Relationships)
	}
	if s.Metadata.Warnings[0].Location != "a" {
		t.Errorf("warnings = %v", s.Metadata.Warnings)
	}
}

func TestParentLocation(t *testing.T) {
	for in, want := range map[string]string{
		"a.ear":                           "",
		"":                                "",
		"a.ear!/lib/b.jar":                "a.ear",
		"a.ear!/lib/b.jar!/META-INF/x.MF": "a.ear!/lib/b.jar",
	} {
		if got := ParentLocation(in); got != want {
			t.Errorf("ParentLocation(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMergeAssets(t *testing.T) {
	tls := func(loc string, suites ...string) *CryptoAsset {
		a := &CryptoAsset{ID: "t", AssetType: AssetProtocol, Name: "TLS", Protocol: &Protocol{Type: "tls"}, Evidence: []Evidence{{Location: loc}}}
		for _, n := range suites {
			a.Protocol.CipherSuites = append(a.Protocol.CipherSuites, CipherSuite{Name: n})
		}
		return a
	}
	s := New()
	s.Merge(&Partial{CryptoAssets: []*CryptoAsset{tls("b", "y", "x")}}) // the first of an empty scan
	s.Merge(&Partial{CryptoAssets: []*CryptoAsset{tls("a", "x"), {ID: "k", AssetType: AssetAlgorithm, Name: "AES"}, tls("b")}})
	s.Merge(&Partial{CryptoAssets: []*CryptoAsset{s.Asset("t")}}) // itself
	s.Normalize()
	if len(s.CryptoAssets) != 2 || s.CryptoAssets[0].Name != "AES" || s.Asset("missing") != nil {
		t.Fatalf("assets = %+v", s.CryptoAssets)
	}
	a := s.Asset("t")
	if len(a.Evidence) != 2 || a.Evidence[0].Location != "a" || len(a.Protocol.CipherSuites) != 2 || a.Protocol.CipherSuites[0].Name != "x" {
		t.Errorf("merged = %+v %+v", a, a.Protocol)
	}
	if AssetID("a", "b") != AssetID("a", "b") || AssetID("a", "b") == AssetID("a", "c") {
		t.Error("asset IDs")
	}
	var p Partial
	if p.AddAsset(a) != a || len(p.CryptoAssets) != 1 {
		t.Error("AddAsset")
	}
}

func TestDismissed(t *testing.T) {
	v := &Vulnerability{Affects: []Affected{{}, {Linked: []string{"a.F"}}, {Assessment: &Assessment{Status: StatusNotAffected, Justification: "vulnerable_code_not_present"}}, {Assessment: &Assessment{Status: StatusAffected}}}}
	for i, want := range []string{"", "vulnerable code linked", "not affected: vulnerable code not present", "affected"} {
		if got := v.Affects[i].Describe(); got != want || v.Affects[i].Dismissed() != (i == 2) {
			t.Errorf("%d: %q", i, got)
		}
	}
	if v.Dismissed() || (&Vulnerability{}).Dismissed() {
		t.Error("dismissed")
	}
	v.Affects = v.Affects[2:3]
	if !v.Dismissed() {
		t.Error("not dismissed")
	}
}

func TestDate(t *testing.T) {
	start, again := time.Unix(1, 0), time.Unix(2, 0)
	if d := (Metadata{StartedAt: start}).Date(); d != start {
		t.Error(d)
	}
	if d := (Metadata{StartedAt: start, RecheckedAt: &again}).Date(); d != again {
		t.Error(d)
	}
}
