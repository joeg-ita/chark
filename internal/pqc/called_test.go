package pqc

import (
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
)

// The same algorithm in two modules is two steps, each with the libraries of its own.
func TestStepsByModule(t *testing.T) {
	sign := find(t, "RSA-PSS-3072-SHA-256").Asset(model.Evidence{Location: "a/x.py"}, model.Evidence{Location: "b/y.py"}, model.Evidence{Location: "b/z.py"}, model.Evidence{Location: "c/z.py"})
	s := model.New()
	s.Metadata.Target.Root, s.Metadata.Modules = "root", []string{"a", "b"}
	s.Components = []*model.Component{
		{ID: "root", Name: "repo", Locations: []string{"."}},
		{ID: "old", Ecosystem: "pypi", Name: "cryptography", Version: "41.0.0", Locations: []string{"a/poetry.lock"}},
		{ID: "new", Ecosystem: "pypi", Name: "cryptography", Version: "49.0.0", Locations: []string{"b/poetry.lock"}},
	}
	s.CryptoAssets = []*model.CryptoAsset{sign}
	s.Relationships = []model.Relationship{{From: "root", To: sign.ID, Type: model.RelUses}}
	how := map[string]string{}
	for _, st := range Assess(s, profiles(t, "nist-ir8547")).Plan {
		how[st.Module] = strings.Join(st.How, "\n")
		if len(st.Assets) != 1 {
			t.Errorf("%q: assets = %v", st.Module, st.Assets)
		}
	}
	if len(how) != 3 || !strings.HasPrefix(how["a"], "cryptography 41.0.0: upgrade") || !strings.HasPrefix(how["b"], "cryptography 49.0.0 has") || how[""] != "" {
		t.Errorf("how = %q", how)
	}
}

// The plan of a repository says how to begin, for the libraries that the code calls.
func TestStepsOfSource(t *testing.T) {
	sign := find(t, "RSA-PSS-3072-SHA-256").Asset(
		model.Evidence{Location: "a.py", Library: "jwt"}, model.Evidence{Location: "b.py", Library: "gone"}, model.Evidence{Location: "m.go"})
	inJar := find(t, "ECDSA-P-256-SHA-256").Asset(model.Evidence{Location: "x.jar!/A.class", Library: "bc"})
	s := model.New()
	s.Metadata.Target.Root = "root"
	s.Components = []*model.Component{
		{ID: "root", Name: "repo", Locations: []string{"."}},
		{ID: "jwt", Ecosystem: "pypi", Name: "pyjwt", Version: "2.8.0", Locations: []string{"poetry.lock"}},
		{ID: "crypt", Ecosystem: "pypi", Name: "cryptography", Version: "41.0.0", Locations: []string{"poetry.lock"}},
		{ID: "npm", Ecosystem: "npm", Name: "@noble/post-quantum", Version: "0.2.0", Locations: []string{"package-lock.json"}},
		{ID: "x", Ecosystem: "maven", Name: "x", Locations: []string{"x.jar"}},
		{ID: "bc", Ecosystem: "maven", Group: "org.bouncycastle", Name: "bcprov-jdk18on", Version: "1.70", Locations: []string{"bcprov.jar"}},
	}
	s.CryptoAssets = []*model.CryptoAsset{sign, inJar}
	s.Relationships = []model.Relationship{{From: "root", To: sign.ID, Type: model.RelUses}, {From: "x", To: inJar.ID, Type: model.RelUses}}
	steps := map[string]model.PQCStep{}
	for _, st := range Assess(s, profiles(t, "nist-ir8547")).Plan {
		steps[st.Component] = st
	}

	root := steps["root"]
	if !slices.Equal(root.Libraries, []string{"jwt"}) {
		t.Errorf("libraries = %v", root.Libraries)
	}
	how := strings.Join(root.How, "\n")
	for _, want := range []string{"pyjwt 2.8.0, which the code calls: no version known to chark", "cryptography 41.0.0: upgrade to 49.0.0 for ML-DSA-44", "\nGo 1."} {
		if !strings.Contains(how, want) {
			t.Errorf("no %q in:\n%s", want, how)
		}
	}
	// First what the code calls; nothing for the languages without a use, or to establish keys.
	if !strings.HasPrefix(how, "pyjwt") || strings.Contains(how, "noble") || strings.Contains(how, "bcprov") || strings.Contains(how, "JDK") || strings.Contains(how, "ML-KEM") {
		t.Errorf("how:\n%s", how)
	}
	x := steps["x"]
	if !slices.Equal(x.Libraries, []string{"bc"}) || len(x.How) != 2 || !strings.HasPrefix(x.How[0], "bcprov-jdk18on 1.70: upgrade to 1.79") || !strings.HasPrefix(x.How[1], "JDK") {
		t.Errorf("step of the jar: %+v", x)
	}
}
