package trust

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// world is what is in the targets. A key has the name of who has it, and it is its fingerprint.
type world struct {
	rows   []store.TrustMatch
	keys   map[string]*ecdsa.PrivateKey
	proofs map[string]model.CertificateProof
}

func newWorld() *world {
	return &world{keys: map[string]*ecdsa.PrivateKey{}, proofs: map[string]model.CertificateProof{}}
}

func (w *world) key(name string) *ecdsa.PrivateKey {
	if w.keys[name] == nil {
		w.keys[name] = must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	}
	return w.keys[name]
}

func (w *world) add(at string, x store.IndexedTrust) *store.IndexedTrust {
	project, target, _ := strings.Cut(at, "/")
	x.Quantum, x.Algorithm, x.Location, x.Places = model.QuantumVulnerable, "EC-P-256", x.Role+".pem", 1
	w.rows = append(w.rows, store.TrustMatch{Project: project, Target: target, ScanID: "s", IndexedTrust: x})
	// As in the database, the rows of a target are together.
	slices.SortStableFunc(w.rows, func(a, b store.TrustMatch) int {
		return strings.Compare(a.Project+"/"+a.Target, b.Project+"/"+b.Target)
	})
	for i := range w.rows {
		if w.rows[i].Project == project && w.rows[i].Target == target && w.rows[i].Asset == x.Asset && w.rows[i].Certificate == x.Certificate && w.rows[i].Role == x.Role && w.rows[i].Key == x.Key {
			return &w.rows[i].IndexedTrust
		}
	}
	return nil
}

func (w *world) private(at, key string) *store.IndexedTrust {
	return w.add(at, store.IndexedTrust{Role: store.TrustPrivate, Key: key, Name: "private key"})
}

// cert adds the certificate of a key signed by another one. Its fingerprint is key<issuer.
func (w *world) cert(at, key, issuer string, ca bool) *store.IndexedTrust {
	id := key + "<" + issuer
	digest := crypto.SHA256.New()
	digest.Write([]byte(id))
	d := digest.Sum(nil)
	w.proofs[id] = model.CertificateProof{Key: must(x509.MarshalPKIXPublicKey(w.key(key).Public())), Scheme: "ECDSA", Hash: "SHA-256", Digest: d, Signature: must(ecdsa.SignASN1(rand.Reader, w.key(issuer), d))}
	return w.add(at, store.IndexedTrust{Role: store.TrustCertificate, Key: key, Certificate: id, Name: key, Subject: "CN=" + key, Issuer: "CN=" + issuer, CA: ca})
}

func (w *world) build(t *testing.T, o Options) api.TrustMap {
	t.Helper()
	m, err := Map(w.rows, func(ids []string) (map[string]model.CertificateProof, error) { return w.proofs, nil }, o)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func links(g api.TrustGroup) string {
	var out []string
	for _, l := range g.Links {
		s := l.Issuer + ">" + l.Subject
		if !l.Verified {
			s += "?"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func steps(g api.TrustGroup) string {
	var out []string
	for _, s := range g.Order {
		var at []string
		for _, p := range s.Places {
			at = append(at, p.Project+"/"+p.Target)
		}
		line := s.Action + " " + strings.Join(s.Keys, ",") + " in " + strings.Join(at, ",")
		if s.Missing != nil {
			line += " missing " + strings.Join(s.Missing, ",")
		}
		out = append(out, line)
	}
	return strings.Join(out, "; ")
}

// Who verifies comes first, then who signs, from the root down, and at the end nobody trusts the
// old keys any more.
func TestChain(t *testing.T) {
	w := newWorld()
	w.private("infra/ca", "root")
	w.cert("infra/ca", "root", "root", true)
	w.private("infra/ca2", "inter")
	w.cert("infra/ca2", "inter", "root", true)
	w.private("shop/web", "leaf")
	w.cert("shop/web", "leaf", "inter", false)
	w.cert("shop/web", "inter", "root", true)
	w.cert("billing/api", "root", "root", true)
	w.private("other/x", "alone")
	m := w.build(t, Options{})
	if len(m.Groups) != 1 || m.Hidden != 1 {
		t.Fatalf("%+v", m)
	}
	g := m.Groups[0]
	if got := links(g); got != "root>inter inter>leaf" {
		t.Errorf("links %s", got)
	}
	if g.Keys[0].Name != "root" || g.Keys[1].Name != "inter" || g.Keys[2].Name != "leaf" || g.Keys[0].Shared {
		t.Errorf("%+v", g.Keys)
	}
	if got, want := steps(g), "accept root,inter in billing/api,shop/web; replace root in infra/ca; replace inter in infra/ca2; replace leaf in shop/web; retire root,inter in billing/api,shop/web"; got != want {
		t.Errorf("%s\nwant %s", got, want)
	}
	if h := g.Keys[2].Holders; len(h) != 1 || !h[0].Private || h[0].Places != 2 || h[0].Location != "private.pem" {
		t.Errorf("%+v", h)
	}
	for name, c := range map[string]struct {
		o    Options
		want int
	}{"project": {Options{Project: "shop"}, 1}, "another project": {Options{Project: "other"}, 0}, "all": {Options{All: true}, 2}, "all of a project": {Options{Project: "other", All: true}, 1},
		"key": {Options{Fingerprint: "alone"}, 1}, "certificate": {Options{Fingerprint: "leaf<inter"}, 1}, "nobody": {Options{Fingerprint: "x"}, 0}} {
		if m := w.build(t, c.o); len(m.Groups) != c.want {
			t.Errorf("%s: %+v", name, m)
		}
	}
	if m := w.build(t, Options{All: true, Max: 1}); len(m.Groups) != 1 || m.More != 1 {
		t.Errorf("%+v", m)
	}
}

func TestSharedKey(t *testing.T) {
	w := newWorld()
	w.private("a/x", "jwt").Encrypted = true
	w.private("b/y", "jwt")
	w.add("c/z", store.IndexedTrust{Role: store.TrustPublic, Key: "jwt"})
	w.cert("a/x", "ca", "ca", true)
	w.cert("b/y", "ca", "ca", true)
	m := w.build(t, Options{})
	// A public authority, with nothing that it signed, is not to coordinate.
	if len(m.Groups) != 1 || m.Hidden != 1 {
		t.Fatalf("%+v", m)
	}
	k := m.Groups[0].Keys[0]
	if !k.Shared || k.Name != "EC-P-256 key" || len(k.Holders) != 3 || !k.Holders[0].Encrypted || k.Holders[2].Private {
		t.Errorf("%+v", k)
	}
	if got := steps(m.Groups[0]); got != "accept jwt in c/z; replace jwt in a/x,b/y; retire jwt in c/z" {
		t.Errorf("%s", got)
	}
}

// Nobody has the private key of the authority, but somebody relies on what it signed.
func TestMissingKey(t *testing.T) {
	w := newWorld()
	w.cert("a/x", "ca", "ca", true)
	w.cert("b/y", "leaf", "ca", false)
	m := w.build(t, Options{})
	if len(m.Groups) != 1 {
		t.Fatalf("%+v", m)
	}
	if got := steps(m.Groups[0]); got != "accept ca,leaf in a/x,b/y; replace ca in  missing ca; replace leaf in  missing leaf; retire ca,leaf in a/x,b/y" {
		t.Errorf("%s", got)
	}
}

func TestResistantKeys(t *testing.T) {
	w := newWorld()
	w.private("a/x", "k").Quantum = model.QuantumResistant
	w.private("b/x", "k").Quantum = model.QuantumResistant
	if m := w.build(t, Options{}); len(m.Groups) != 1 || m.Groups[0].Order != nil {
		t.Errorf("%+v", m)
	}
}

// The names are only a hint: the signature decides, and without one a doubt is not a link.
func TestLinks(t *testing.T) {
	two := func(w *world) { // two authorities with the same name
		w.cert("a/x", "ca1", "ca1", true).Subject = "CN=ca"
		w.cert("a/x", "ca2", "ca2", true).Subject = "CN=ca"
		w.cert("b/x", "leaf", "ca2", false).Issuer = "CN=ca"
	}
	unsigned := func(w *world, id string) {
		p := w.proofs[id]
		p.Scheme, p.Hash, p.Digest, p.Signature = "", "", nil, nil
		w.proofs[id] = p
	}
	for name, c := range map[string]struct {
		set  func(w *world)
		want string
	}{
		"same name":           {two, "ca2>leaf"},
		"same name, no proof": {func(w *world) { two(w); unsigned(w, "leaf<ca2") }, ""},
		"by the key ID": {func(w *world) {
			w.cert("a/x", "ca", "ca", true).KeyID = "01"
			c := w.cert("b/x", "leaf", "ca", false)
			c.Issuer, c.IssuerKeyID = "CN=other", "01"
		}, "ca>leaf"},
		"by name": {func(w *world) {
			w.cert("a/x", "ca", "ca", true)
			w.cert("b/x", "leaf", "ca", false)
			unsigned(w, "leaf<ca")
		}, "ca>leaf?"},
		"by name, not a CA": {func(w *world) {
			w.cert("a/x", "ca", "ca", false)
			w.cert("b/x", "leaf", "ca", false)
			unsigned(w, "leaf<ca")
		}, ""},
		"by name, another key": {func(w *world) {
			w.cert("a/x", "ca", "ca", true).KeyID = "01"
			w.cert("b/x", "leaf", "ca", false).IssuerKeyID = "02"
			unsigned(w, "leaf<ca")
		}, ""},
		"false issuer": {func(w *world) { w.cert("a/x", "ca", "ca", true); w.cert("b/x", "leaf", "evil", false).Issuer = "CN=ca" }, ""},
		"by itself":    {func(w *world) { w.cert("a/x", "ca", "ca", true); w.cert("b/x", "ca", "ca", true) }, ""},
		"cross-signed": {func(w *world) {
			w.cert("a/x", "a", "b", true)
			w.cert("a/x", "b", "a", true)
			w.cert("b/x", "leaf", "a", false)
		}, "b>a a>b a>leaf"},
	} {
		w := newWorld()
		c.set(w)
		var got []string
		for _, g := range w.build(t, Options{All: true}).Groups {
			if l := links(g); l != "" {
				got = append(got, l)
			}
		}
		if s := strings.Join(got, "|"); s != c.want {
			t.Errorf("%s: %q, want %q", name, s, c.want)
		}
	}
	w := newWorld()
	w.cert("a/x", "ca", "ca", true)
	w.cert("a/x", "leaf", "ca", false)
	if _, err := Map(w.rows, func([]string) (map[string]model.CertificateProof, error) { return nil, errors.New("down") }, Options{}); err == nil {
		t.Error("no error")
	}
}

func TestLevels(t *testing.T) {
	for in, want := range map[string]string{
		"a>b b>c a>c":         "a;b;c",
		"a>b b>a b>c":         "a,b;c",
		"r>a a>b b>a b>c d>c": "d,r;a,b;c", // two that sign each other, below a root
		"a>a a>b":             "a;b",
	} {
		g := &api.TrustGroup{}
		seen := map[string]bool{}
		for _, l := range strings.Fields(in) {
			from, to, _ := strings.Cut(l, ">")
			g.Links = append(g.Links, api.TrustLink{Issuer: from, Subject: to})
			for _, k := range []string{from, to} {
				if !seen[k] {
					seen[k] = true
					g.Keys = append(g.Keys, api.TrustKey{Fingerprint: k})
				}
			}
		}
		var got []string
		for _, l := range levels(g, func(api.TrustKey) bool { return true }) {
			got = append(got, strings.Join(l, ","))
		}
		if s := strings.Join(got, ";"); s != want {
			t.Errorf("%s: %s, want %s", in, s, want)
		}
	}
}

// Many certificates with the same names cannot keep the server busy, and the map says it.
func TestTooManyChecks(t *testing.T) {
	defer func(n int) { maxChecks = n }(maxChecks)
	maxChecks = 1
	w := newWorld()
	w.cert("a/x", "ca", "ca", true)
	w.cert("a/x", "l1", "ca", false)
	w.cert("a/x", "l2", "ca", false)
	if m := w.build(t, Options{All: true}); m.Unchecked != 1 || len(m.Groups) != 2 {
		t.Errorf("%+v", m)
	}
}

// What cannot be placed is counted, and the files of the tests are left out unless asked for.
func TestCounts(t *testing.T) {
	w := newWorld()
	w.private("a/x", "")
	w.add("a/x", store.IndexedTrust{Role: store.TrustPublic})
	old := w.cert("b/x", "k", "k", true)
	old.Key = ""
	w.private("c/x", "test").Development = true
	w.private("d/x", "test").Development = true
	m := w.build(t, Options{})
	if m.UnknownKeys != 1 || m.ScanAgain != 1 || len(m.Groups) != 0 || m.Hidden != 0 {
		t.Errorf("%+v", m)
	}
	m = w.build(t, Options{All: true})
	if len(m.Groups) != 1 || !m.Groups[0].Keys[0].Holders[0].Development || steps(m.Groups[0]) != "replace test in  missing test" {
		t.Errorf("%+v", m)
	}
}

// The groups that matter more come first, always in the same order.
func TestSort(t *testing.T) {
	w := newWorld()
	w.cert("a/x", "public", "public", true)
	w.cert("b/x", "site", "public", false)
	w.private("a/x", "one")
	w.add("b/x", store.IndexedTrust{Role: store.TrustPublic, Key: "one"})
	w.private("a/x", "two")
	w.private("b/x", "two")
	var got []string
	for _, g := range w.build(t, Options{}).Groups {
		got = append(got, g.Keys[0].Fingerprint)
	}
	if fmt.Sprint(got) != "[two one public]" {
		t.Errorf("%v", got)
	}
}

func TestSignedBy(t *testing.T) {
	rsaKey, small := must(rsa.GenerateKey(rand.Reader, 2048)), must(x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: must(rsa.GenerateKey(rand.Reader, 1024)).N, E: 3}))
	ec := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	spki := func(k crypto.Signer) []byte { return must(x509.MarshalPKIXPublicKey(k.Public())) }
	d := make([]byte, 32)
	pkcs1 := must(rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d))
	pss := must(rsa.SignPSS(rand.Reader, rsaKey, crypto.SHA256, d, nil))
	for name, c := range map[string]struct {
		scheme    string
		signature []byte
		key       []byte
		ok, known bool
	}{
		"pkcs1":            {"RSASSA-PKCS1", pkcs1, spki(rsaKey), true, true},
		"pss":              {"RSASSA-PSS", pss, spki(rsaKey), true, true},
		"another scheme":   {"RSASSA-PSS", pkcs1, spki(rsaKey), false, true},
		"another key":      {"RSASSA-PKCS1", pkcs1, small, false, true},
		"another type":     {"RSASSA-PKCS1", pkcs1, spki(ec), false, true},
		"another type, EC": {"ECDSA", pkcs1, spki(rsaKey), false, true},
		"ed25519":          {"ECDSA", pkcs1, spki(ed), false, false},
		"not a key":        {"ECDSA", pkcs1, []byte("x"), false, false},
		"no key":           {"ECDSA", pkcs1, nil, false, false},
	} {
		ok, known := signedBy(model.CertificateProof{Scheme: c.scheme, Hash: "SHA-256", Digest: d, Signature: c.signature}, model.CertificateProof{Key: c.key})
		if ok != c.ok || known != c.known {
			t.Errorf("%s: %v %v", name, ok, known)
		}
	}
	if _, known := signedBy(model.CertificateProof{Scheme: "ECDSA", Hash: "SHA-256", Digest: d[:5], Signature: d}, model.CertificateProof{Key: spki(ec)}); known {
		t.Error("a digest that is too short")
	}
}
