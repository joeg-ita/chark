package pqc

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/pkg/model"
)

func profiles(t *testing.T, ids ...string) []*Profile {
	t.Helper()
	var out []*Profile
	for _, p := range Builtin() {
		if slices.Contains(ids, p.ID) {
			out = append(out, p)
		}
	}
	if len(out) != len(ids) {
		t.Fatalf("profiles %v not found", ids)
	}
	return out
}

func find(t *testing.T, name string) kb.Algorithm {
	t.Helper()
	a, ok := kb.Find(name)
	if !ok {
		t.Fatalf("unknown algorithm %s", name)
	}
	return a
}

// The dates here are copied by hand from the documents: this table is the check of the profiles.
func TestBuiltinProfiles(t *testing.T) {
	const today = "2026-12-27"
	for _, c := range []struct{ profile, algorithm, status, deprecated, deadline string }{
		{"nist-ir8547", "RSA-2048", "transition", "2030-12-31", "2035-12-31"},
		{"nist-ir8547", "RSA-4096", "transition", "2030-12-31", "2035-12-31"},
		{"nist-ir8547", "RSA-1024", "disallowed", "", ""},
		{"nist-ir8547", "ECDSA-P-384-SHA-384", "transition", "2030-12-31", "2035-12-31"},
		{"nist-ir8547", "Ed25519", "transition", "2030-12-31", "2035-12-31"},
		{"nist-ir8547", "X25519", "transition", "2030-12-31", "2035-12-31"},
		{"nist-ir8547", "ML-KEM-512", "acceptable", "", ""},
		{"nist-ir8547", "SHA-224", "transition", "", "2030-12-31"},
		{"nist-ir8547", "SHA-1", "deprecated", "", "2030-12-31"},
		{"nist-ir8547", "HMAC-SHA-1", "deprecated", "", "2030-12-31"},
		{"nist-ir8547", "MD5", "disallowed", "", ""},
		{"nist-ir8547", "AES-128-GCM", "acceptable", "", ""},
		{"nist-ir8547", "ChaCha20-Poly1305", "", "", ""}, // not a standard of NIST: nothing is said
		{"cnsa2", "RSA-4096", "transition", "2026-12-31", "2031-12-31"},
		{"cnsa2", "ML-KEM-768", "transition", "2026-12-31", "2031-12-31"},
		{"cnsa2", "ML-KEM-1024", "acceptable", "", ""},
		{"cnsa2", "ML-DSA-87", "acceptable", "", ""},
		{"cnsa2", "SLH-DSA-SHA2-256s", "transition", "2026-12-31", "2031-12-31"},
		{"cnsa2", "LMS", "acceptable", "", ""},
		{"cnsa2", "AES-256-GCM", "acceptable", "", ""},
		{"cnsa2", "AES-128-GCM", "transition", "2026-12-31", "2031-12-31"},
		{"cnsa2", "AES-GCM", "unknown", "", ""},
		{"cnsa2", "SHA-256", "transition", "2026-12-31", "2031-12-31"},
		{"cnsa2", "HMAC-SHA-384", "acceptable", "", ""},
		{"eu-pqc-roadmap", "ECDH-P-256", "transition", "2030-12-31", "2035-12-31"},
		{"eu-pqc-roadmap", "ECDSA-P-256-SHA-256", "transition", "", "2035-12-31"},
		{"eu-pqc-roadmap", "AES-128-CBC", "", "", ""},
		{"eu-pqc-high-risk", "ECDSA-P-256-SHA-256", "transition", "", "2030-12-31"},
		{"bsi-tr-02102", "RSA-2048", "disallowed", "", ""},
		{"bsi-tr-02102", "ECDH-P-256", "transition", "", "2031-12-31"},
		{"bsi-tr-02102", "RSA-PSS-3072-SHA-256", "transition", "", "2035-12-31"},
		{"bsi-tr-02102", "RSA-3072", "transition", "", "2031-12-31"}, // a key of unknown use: the nearest
		{"bsi-tr-02102", "DSA-3072", "transition", "", "2029-12-31"},
		{"bsi-tr-02102", "ML-KEM-512", "disallowed", "", ""},
		{"bsi-tr-02102", "ML-KEM-768", "acceptable", "", ""},
		{"bsi-tr-02102", "SHA-1", "disallowed", "", ""},
	} {
		a := find(t, c.algorithm)
		v := profiles(t, c.profile)[0].verdict(describe(a.Name, &a.Algorithm), today)
		if v == nil {
			v = &model.PQCVerdict{}
		}
		if v.Status != c.status || v.Deprecated != c.deprecated || v.Deadline != c.deadline {
			t.Errorf("%s %s: %+v, want %s %s %s", c.profile, c.algorithm, *v, c.status, c.deprecated, c.deadline)
		}
	}
	for _, p := range Builtin() {
		if p.Source == "" || p.Edition == "" || p.Checked == "" {
			t.Errorf("%s does not say where it comes from", p.ID)
		}
	}
}

// The status changes on the day after the date.
func TestStatusByDay(t *testing.T) {
	a := find(t, "RSA-2048")
	p := profiles(t, "nist-ir8547")[0]
	for day, want := range map[string]string{"2030-12-31": "transition", "2031-01-01": "deprecated", "2035-12-31": "deprecated", "2036-01-01": "disallowed"} {
		if v := p.verdict(describe(a.Name, &a.Algorithm), day); v.Status != want {
			t.Errorf("%s: %s, want %s", day, v.Status, want)
		}
	}
}

func TestParse(t *testing.T) {
	head := "id: a\ntitle: b\n"
	for name, in := range map[string]string{
		"no id": "title: b\nrules: [{match: {below: 1}, status: disallowed}]", "comma": "id: a,b\ntitle: b\nrules: [{match: {below: 1}, status: disallowed}]",
		"no rules": head, "unknown field": head + "x: 1", "matches everything": head + "rules: [{status: disallowed}]",
		"unknown use":       head + "rules: [{match: {use: [x]}, status: disallowed}]",
		"unknown algorithm": head + "rules: [{match: {names: [RSA-PKCS]}, status: disallowed}]",
		"unknown status":    head + "rules: [{match: {below: 1}, status: bad}]",
		"no status":         head + "rules: [{match: {below: 1}}]",
		"both":              head + "rules: [{match: {below: 1}, status: disallowed, phases: [{after: 2030-12-31, status: disallowed}]}]",
		"bad date":          head + "rules: [{match: {below: 1}, phases: [{after: 2030, status: disallowed}]}]",
		"wrong order":       head + "rules: [{match: {below: 1}, phases: [{after: 2031-12-31, status: deprecated}, {after: 2030-12-31, status: disallowed}]}]",
		"bad replacement":   head + "replace: {signature: x}\nrules: [{match: {below: 1}, status: disallowed}]",
		"bad replaced use":  head + "replace: {x: AES-256}\nrules: [{match: {below: 1}, status: disallowed}]",
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f := filepath.Join(t.TempDir(), "p.yaml")
	if _, err := Load(f); err == nil {
		t.Error("missing file accepted")
	}
	if err := os.WriteFile(f, []byte(head), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(f); err == nil || !strings.Contains(err.Error(), "p.yaml") {
		t.Errorf("error = %v", err)
	}
	if err := os.WriteFile(f, []byte(head+"rules: [{match: {below: 1}, status: disallowed}]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := Load(f); err != nil || p.ID != "a" {
		t.Errorf("%+v, %v", p, err)
	}
}

func scan(t *testing.T) (*model.Scan, func(component, name string, ev model.Evidence) *model.CryptoAsset) {
	s := model.New()
	s.Metadata.StartedAt = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	s.Components = []*model.Component{
		{ID: "app", Ecosystem: "maven", Name: "app"}, {ID: "bc", Ecosystem: "maven", Group: "org.bouncycastle", Name: "bcprov-jdk18on", Version: "1.70"},
		{ID: "bin", Ecosystem: "golang", Name: "tool", Locations: []string{"tool"}}, {ID: "std", Ecosystem: "golang", Name: "stdlib", Version: "1.25.0", Locations: []string{"tool"}},
		{ID: "std2", Ecosystem: "golang", Name: "stdlib", Version: "1.20", Locations: []string{"other"}},
		{ID: "bcrypt", Ecosystem: "maven", Group: "org.mindrot", Name: "jbcrypt", Version: "0.4"}, {ID: "root", Name: "root"},
	}
	add := func(component, name string, ev model.Evidence) *model.CryptoAsset {
		a := find(t, name).Asset(ev)
		p := &model.Partial{}
		p.AddAsset(a)
		p.Relate(component, a.ID, model.RelUses)
		s.Merge(p)
		return s.Asset(a.ID)
	}
	return s, add
}

func step(p *model.PQC, component, kind string) *model.PQCStep {
	for i := range p.Plan {
		if p.Plan[i].Component == component && p.Plan[i].Kind == kind {
			return &p.Plan[i]
		}
	}
	return &model.PQCStep{}
}

func TestPlan(t *testing.T) {
	s, add := scan(t)
	rsa := add("app", "RSA-OAEP-2048", model.Evidence{Location: "A.class", Context: "Cipher"})
	add("app", "MD5", model.Evidence{Location: "A.class"})
	add("app", "3DES-CBC", model.Evidence{Location: "A.class"})
	add("app", "AES-256-GCM", model.Evidence{Location: "A.class"})
	add("app", "EC-P-256", model.Evidence{Location: "A.class"})
	linked := add("bin", "ECDSA-P-256-SHA-256", model.Evidence{Location: "tool", Context: model.EvidenceLinked})
	p := Assess(s, profiles(t, "nist-ir8547", "eu-pqc-roadmap"))
	if p.AsOf != "2026-12-27" || len(p.Profiles) != 2 || p.Profiles[0].Source == "" {
		t.Errorf("%+v", p)
	}
	if a := p.Asset(rsa.ID); a.Quantum != "vulnerable" || a.Deadline != "2035-12-31" || len(a.Verdicts) != 2 || a.Linked {
		t.Errorf("RSA: %+v", a)
	}
	if a := p.Asset(linked.ID); !a.Linked {
		t.Errorf("linked: %+v", a)
	}
	key := step(p, "app", "key-establishment")
	if key.Deadline != "2035-12-31" || !strings.Contains(key.Action, "ML-KEM-768") || !strings.Contains(strings.Join(key.How, "\n"), "bcprov-jdk18on 1.70: upgrade to 1.79 for ML-KEM-512") ||
		!strings.Contains(strings.Join(key.How, "\n"), "JDK 24") {
		t.Errorf("key establishment: %+v", key)
	}
	sig := step(p, "bin", "signature")
	if !sig.Linked || strings.Contains(strings.Join(sig.How, "\n"), "ML-KEM") || !strings.Contains(strings.Join(sig.How, "\n"), "upgrade to 1.27 for ML-DSA-44") || strings.Contains(strings.Join(sig.How, "\n"), "1.20") {
		t.Errorf("signature: %+v", sig)
	}
	if how := strings.Join(key.How, "\n"); strings.Contains(how, "ML-DSA-44") {
		t.Errorf("signatures to establish keys: %s", how)
	}
	for kind, want := range map[string]string{"hash": "SHA-256", "cipher": "AES-256", "public-key": "Find what"} {
		if st := step(p, "app", kind); !strings.Contains(st.Action, want) {
			t.Errorf("%s: %+v", kind, st)
		}
	}
	if last := p.Plan[len(p.Plan)-1]; !last.Linked || p.Plan[0].Classical || p.Plan[0].Deprecated != "2030-12-31" || !step(p, "app", "hash").Classical {
		t.Errorf("order: %+v", p.Plan)
	}
	if n := len(p.Libraries); n != 3 { // jbcrypt has no public key cryptography
		t.Errorf("libraries: %+v", p.Libraries)
	}
	// A stricter profile asks for more.
	p = Assess(s, profiles(t, "nist-ir8547", "cnsa2"))
	if st := step(p, "app", "key-establishment"); st.Deadline != "2031-12-31" || !strings.Contains(st.Action, "ML-KEM-1024") {
		t.Errorf("CNSA: %+v", st)
	}
}

func TestCertificatesAndKeys(t *testing.T) {
	s, _ := scan(t)
	p := &model.Partial{}
	key, sig := p.AddAsset(find(t, "EC-P-256").Asset()), p.AddAsset(find(t, "ECDSA-SHA-256").Asset())
	for id, year := range map[string]int{"short": 2027, "long": 2040} {
		p.AddAsset(&model.CryptoAsset{ID: id, AssetType: model.AssetCertificate, Evidence: []model.Evidence{{Location: "x"}},
			Certificate: &model.Certificate{PublicKey: key.ID, Signature: sig.ID, NotAfter: time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)}})
		p.Relate("root", id, model.RelUses)
	}
	p.AddAsset(&model.CryptoAsset{ID: "key", AssetType: model.AssetMaterial, Evidence: []model.Evidence{{Location: "x"}}, Material: &model.Material{Type: model.MaterialPrivateKey, Algorithm: key.ID}})
	p.AddAsset(&model.CryptoAsset{ID: "secret", AssetType: model.AssetMaterial, Evidence: []model.Evidence{{Location: "x"}}, Material: &model.Material{Type: model.MaterialSecretKey}})
	p.Relate("root", "key", model.RelUses)
	s.Merge(p)
	r := Assess(s, profiles(t, "nist-ir8547"))
	if len(r.Assets) != 4 {
		t.Errorf("the algorithms of a certificate are not assets of their own: %+v", r.Assets)
	}
	if a := r.Asset("short"); a.Deadline != "2035-12-31" || !strings.Contains(a.Note, "2027-01-01, before") {
		t.Errorf("%+v", a)
	}
	if a := r.Asset("long"); !strings.Contains(a.Note, "after the deadline") {
		t.Errorf("%+v", a)
	}
	if a := r.Asset("key"); a.Quantum != "vulnerable" {
		t.Errorf("%+v", a)
	}
	if a := r.Asset("secret"); a.Quantum != "unknown" || a.Status != "" || a.Note == "" {
		t.Errorf("%+v", a)
	}
	if st := step(r, "root", "certificate"); len(st.Assets) != 2 || st.How != nil {
		t.Errorf("%+v", st)
	}
	if st := step(r, "root", "keys"); len(st.Assets) != 1 {
		t.Errorf("%+v", st)
	}
}

func TestProtocolsAndHybrids(t *testing.T) {
	s, add := scan(t)
	suite := func(name string, algs ...string) model.CipherSuite {
		out := model.CipherSuite{Name: name}
		for _, a := range algs {
			out.Algorithms = append(out.Algorithms, add("root", a, model.Evidence{Location: "sshd_config", Line: 1, Context: name}).ID)
		}
		return out
	}
	hybrid := suite("mlkem768x25519-sha256", "ML-KEM-768", "X25519", "SHA-256")
	classical := suite("ecdh-sha2-nistp256", "ECDH-P-256", "SHA-256")
	p := &model.Partial{}
	for id, pr := range map[string]*model.Protocol{
		"tls12": {Type: "tls", Version: "1.2"}, "tls13": {Type: "tls", Version: "1.3"}, "ssh": {Type: "ssh", Version: "2.0"},
		"ssh-hybrid": {Type: "ssh", Version: "2.0", CipherSuites: []model.CipherSuite{classical, hybrid}}, "ssh-old": {Type: "ssh", Version: "2.0", CipherSuites: []model.CipherSuite{classical, {Name: "x", Algorithms: []string{"missing"}}}},
	} {
		p.AddAsset(&model.CryptoAsset{ID: id, AssetType: model.AssetProtocol, Name: id, Protocol: pr, Evidence: []model.Evidence{{Location: "x"}}})
		p.Relate("root", id, model.RelUses)
	}
	s.Merge(p)
	r := Assess(s, profiles(t, "nist-ir8547"))
	for id, want := range map[string]string{"tls12": "vulnerable", "tls13": "unknown", "ssh": "unknown", "ssh-hybrid": "hybrid", "ssh-old": "vulnerable"} {
		if a := r.Asset(id); a.Quantum != want || a.Note == "" {
			t.Errorf("%s: %+v, want %s", id, a, want)
		}
	}
	if a := r.Asset(find(t, "X25519").ID()); a.Quantum != "hybrid" || a.Status != "" {
		t.Errorf("X25519 in a hybrid: %+v", a)
	}
	if a := r.Asset(find(t, "ECDH-P-256").ID()); a.Quantum != "vulnerable" {
		t.Errorf("ECDH: %+v", a)
	}
	how := strings.Join(step(r, "root", "protocol").How, "\n")
	if !strings.Contains(how, "X25519MLKEM768") || !strings.Contains(how, "mlkem768x25519-sha256") {
		t.Errorf("how: %s", how)
	}
	how = strings.Join(step(Assess(s, profiles(t, "cnsa2")), "root", "protocol").How, "\n")
	if !strings.Contains(how, "SecP384r1MLKEM1024") || !strings.Contains(how, "mlkem1024nistp384-sha384") {
		t.Errorf("CNSA: %s", how)
	}
	// The same X25519, also used alone somewhere else.
	add("root", "X25519", model.Evidence{Location: "A.class", Context: "KeyAgreement X25519"})
	if a := Assess(s, profiles(t, "nist-ir8547")).Asset(find(t, "X25519").ID()); a.Quantum != "vulnerable" {
		t.Errorf("X25519 also alone: %+v", a)
	}
}

func TestUnknown(t *testing.T) {
	for name, want := range map[string]string{"Mac chosen at run time": "unknown", "Blowfish": "unknown", "HPKE": "unknown", "AES": "resistant", "DES": "weak", "SM2": "vulnerable", "ML-DSA": "resistant"} {
		a := kb.Algorithm{Algorithm: model.Algorithm{Primitive: "unknown"}}
		if !strings.Contains(name, " ") {
			a = find(t, name)
		}
		if d := describe(name, &a.Algorithm); d.quantum != want {
			t.Errorf("%s: %s, want %s", name, d.quantum, want)
		}
	}
}
