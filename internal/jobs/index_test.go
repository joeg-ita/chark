package jobs

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/model"
)

func TestIndexOf(t *testing.T) {
	s := model.New()
	s.Metadata.Target.Root = "root"
	s.Metadata.VulnDB = &model.VulnDB{}
	s.Components = []*model.Component{{ID: "root", Name: "app"}, {ID: "none"},
		{ID: "a", Ecosystem: "maven", Group: "g", Name: "x", Version: "1", Scope: model.ScopeExcluded}, {ID: "b", Ecosystem: "maven", Group: "g", Name: "x", Version: "1", PURL: "pkg:maven/g/x@1"},
		{ID: "bad", Ecosystem: "npm", Name: strings.Repeat("é", 400) + "\x00", Version: "1\x00\xff", Scope: model.ScopeExcluded}}
	no := &model.Assessment{Status: model.StatusNotAffected}
	s.Vulnerabilities = []*model.Vulnerability{
		{ID: "CVE-1", Aliases: []string{"GHSA-a"}, Severity: "high", Exploited: &model.Exploited{}, Affects: []model.Affected{{Component: "a", Assessment: no, Fixed: []string{"2"}}, {Component: "b"}, {Component: "gone"}}},
		{ID: "CVE-2", Severity: "low", Affects: []model.Affected{{Component: "a", Assessment: no}, {Component: "b", Assessment: no}}}}
	got := indexOf(s)
	if !got.Readable || got.Unchecked || got.Format != IndexFormat || len(got.Components) != 2 || len(got.Vulnerabilities) != 2 {
		t.Fatalf("%+v", got)
	}
	if want := (store.IndexedComponent{Ecosystem: "maven", Name: "g:x", Short: "x", Version: "1", PURL: "pkg:maven/g/x@1"}); got.Components[0] != want {
		t.Errorf("%+v", got.Components[0])
	}
	if c := got.Components[1]; c.Name != strings.Repeat("é", 250) || c.Version != "1" || !c.Development {
		t.Errorf("%+v", c)
	}
	if want := (store.IndexedVulnerability{ID: "CVE-1", Names: []string{"cve-1", "ghsa-a"}, Ecosystem: "maven", Component: "g:x", Version: "1", Severity: "high", Exploited: true, Fixed: []string{"2"}}); !reflect.DeepEqual(got.Vulnerabilities[0], want) {
		t.Errorf("%+v", got.Vulnerabilities[0])
	}
	if v := got.Vulnerabilities[1]; v.Status != model.StatusNotAffected {
		t.Errorf("no copy is affected: %+v", v)
	}
	s.Metadata.VulnDB.Unchecked = []string{"npm"}
	if !indexOf(s).Unchecked || !indexOf(model.New()).Unchecked {
		t.Error("what was not checked")
	}
}

func TestIndexOfCryptography(t *testing.T) {
	s := testutil.AddCrypto(testutil.SampleScan())
	war := "app.ear!/web.war!/WEB-INF/classes/B.class"
	s.CryptoAssets[0].Evidence = append(s.CryptoAssets[0].Evidence, model.Evidence{Location: war, Library: "c-lib"}, model.Evidence{Location: war, Line: 2, Library: "c-lib"},
		model.Evidence{Location: "main.go", Context: model.EvidenceLinked, Library: "gone"})
	got := map[string]store.IndexedCrypto{}
	x := indexOf(s)
	for _, c := range x.Crypto {
		got[c.Name+"|"+c.Component+"|"+c.Library] = c
	}
	if !x.NoCryptography {
		t.Error("no detector was used")
	}
	const web, log4j, sum = "com.example:web", "org.apache.logging.log4j:log4j-core", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for key, want := range map[string]store.IndexedCrypto{
		"AES-256-GCM|" + web + "|":          {Type: "algorithm", Names: []string{"aes-256-gcm", "aes"}, Quantum: "resistant", Version: "1.0", Places: 1},
		"AES-256-GCM|" + web + "|" + log4j:  {Type: "algorithm", Names: []string{"aes-256-gcm", "aes"}, Quantum: "resistant", Version: "1.0", LibraryVersion: "2.14.1", Places: 2},
		"AES-256-GCM||":                     {Type: "algorithm", Names: []string{"aes-256-gcm", "aes"}, Quantum: "resistant", Places: 1, Linked: true},
		"example.org|" + web + "|":          {Type: "certificate", Algorithm: "EC-P-256", Names: []string{"example.org", "ec-p-256", "ec"}, Quantum: "vulnerable", Fingerprint: sum, Version: "1.0", Places: 1},
		"EC-P-256 private key|" + web + "|": {Type: "related-crypto-material", Algorithm: "EC-P-256", Names: []string{"ec-p-256 private key", "ec-p-256", "ec"}, Quantum: "vulnerable", Fingerprint: sum, Version: "1.0", Places: 1},
	} {
		c := got[key]
		want.Name, want.Component, want.Library = c.Name, c.Component, c.Library
		if !reflect.DeepEqual(c, want) || c.Name == "" {
			t.Errorf("%s: %+v", key, c)
		}
	}
	// MD5 is only offered by a library, and what a certificate is made of is not a use.
	if len(x.Crypto) != 8 {
		t.Errorf("%d rows: %+v", len(x.Crypto), x.Crypto)
	}
	s.CryptoAssets[0].Properties = map[string]string{model.PropTest: "true"}
	s.Metadata.Plugins = []model.PluginInfo{{Name: "x", Kinds: []string{"crypto-detector"}}}
	if x := indexOf(s); x.NoCryptography || !x.Crypto[0].Development {
		t.Errorf("%+v", x.Crypto[0])
	}
}

func TestIndexOfTrust(t *testing.T) {
	s := testutil.AddCrypto(testutil.SampleScan())
	const sum, place = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "app.ear!/web.war!/WEB-INF/classes/A.class"
	cert := s.Asset("k-cert")
	cert.Certificate.KeyFingerprint, cert.Certificate.KeyID, cert.Certificate.IssuerKeyID, cert.Certificate.CA = "AB", "01", "02", true
	cert.Certificate.Proof = &model.CertificateProof{Key: make([]byte, 5000), Scheme: "ECDSA", Hash: "SHA-256", Digest: []byte{1}, Signature: []byte{2}}
	cert.Properties = map[string]string{model.PropTest: "true"}
	s.CryptoAssets = append(s.CryptoAssets, &model.CryptoAsset{ID: "k-secret", AssetType: model.AssetMaterial, Material: &model.Material{Type: model.MaterialSecretKey}, Evidence: cert.Evidence},
		&model.CryptoAsset{ID: "k-public", AssetType: model.AssetMaterial, Material: &model.Material{Type: model.MaterialPublicKey, Fingerprint: "cd"}, Evidence: append(cert.Evidence, cert.Evidence...)},
		&model.CryptoAsset{ID: "k-nowhere", AssetType: model.AssetMaterial, Material: &model.Material{Type: model.MaterialPublicKey, Fingerprint: "cd"}})
	got := indexOf(s).Trust
	want := []store.IndexedTrust{
		{Asset: "k-cert", Role: store.TrustCertificate, Key: "ab", Certificate: sum, Name: "example.org", Algorithm: "EC-P-256", Quantum: "vulnerable", Subject: "CN=example.org", Issuer: "CN=ca",
			KeyID: "01", IssuerKeyID: "02", CA: true, NotAfter: &cert.Certificate.NotAfter, Location: place, Places: 1, Development: true,
			Proof: model.CertificateProof{Key: make([]byte, 4096), Scheme: "ECDSA", Hash: "SHA-256", Digest: []byte{1}, Signature: []byte{2}}},
		{Asset: "k-key", Role: store.TrustPrivate, Key: sum, Name: "EC-P-256 private key", Algorithm: "EC-P-256", Quantum: "vulnerable", Location: place, Places: 1, Encrypted: true},
		{Asset: "k-public", Role: store.TrustPublic, Key: "cd", Quantum: "unknown", Location: place, Places: 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}

// The service indexes by itself, and a result that cannot be read does not stop it.
func TestIndexLoop(t *testing.T) {
	f := setup(t, nil)
	f.svc.Sweep = time.Hour // the end of the scan wakes it
	ctx := context.Background()
	x, err := f.st.CreateTarget(ctx, store.Target{ProjectID: f.project.ID, Slug: "broken", Name: "B", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.CreateScan(ctx, store.Scan{ProjectID: f.project.ID, TargetID: x.ID, CreatedByKind: "user", CreatedAt: time.Now(), Name: "x", Kind: store.KindFile, Upload: "x"}, store.Quota{Queue: 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.ClaimScan(ctx, "l", time.Now().Add(time.Minute), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.st.FinishScan(ctx, "l", store.ScanOutcome{Status: store.Succeeded, Result: []byte("not gzip")}, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.start(f.svc)
	f.finished(f.upload(store.KindDirectory, "app", targz(t, map[string]string{"requirements.txt": "Django==3.2.0\n"}), "{}").ID, store.Succeeded)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		c, err := f.st.SearchCoverage(ctx, store.Scope{All: true}, IndexFormat)
		if err != nil {
			t.Fatal(err)
		}
		if c == (store.Coverage{Targets: 2, NotIndexed: 1, Unchecked: 1}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%+v\n%s", c, f.log.String())
		}
	}
	if ms, err := f.st.SearchComponents(ctx, store.Scope{All: true}, store.ComponentQuery{Name: "django"}, nil, 10); err != nil || len(ms) != 1 || ms[0].Target != "demo" {
		t.Errorf("%+v, %v", ms, err)
	}
}
