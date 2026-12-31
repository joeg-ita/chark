package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/model"
)

func TestSearch(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	other, err := f.CreateProject(ctx, store.Project{Slug: "api", Name: "API", CreatedAt: f.now})
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := f.CreateTarget(ctx, store.Target{ProjectID: other.ID, Slug: "svc", Name: "Service", CreatedAt: f.now})
	if err != nil {
		t.Fatal(err)
	}
	finished := func(p store.Project, target store.Target, options string) store.Scan {
		t.Helper()
		sc, err := f.CreateScan(ctx, store.Scan{ProjectID: p.ID, CreatedByKind: authz.KindUser, CreatedAt: f.now, TargetID: target.ID, Name: "x", Kind: store.KindFile, Upload: "x", Options: []byte(options)}, store.Quota{Queue: 10})
		if err != nil {
			t.Fatal(err)
		}
		f.claim(sc.ID)
		if err := f.FinishScan(ctx, sc.ID, store.ScanOutcome{Status: store.Succeeded, Result: []byte("r")}, f.now); err != nil {
			t.Fatal(err)
		}
		return sc
	}
	claim := func(want string, format int) store.Scan {
		t.Helper()
		sc, err := f.ClaimIndex(ctx, format)
		if want == "" && errors.Is(err, store.ErrNotFound) {
			return sc
		}
		if err != nil || sc.ID != want {
			t.Fatalf("claimed %s, %v; want %q", sc.ID, err, want)
		}
		return sc
	}
	all := store.Scope{All: true}
	coverage := func(in store.Scope, want store.Coverage) {
		t.Helper()
		if got, err := f.SearchCoverage(ctx, in, 1); got != want || err != nil {
			t.Errorf("coverage %+v, %v; want %+v", got, err, want)
		}
	}
	claim("", 1)
	coverage(all, store.Coverage{})
	first := finished(f.project, f.target, "{}")
	finished(f.project, f.target, `{"asOf":"2026-01-01T00:00:00Z"}`)
	coverage(all, store.Coverage{Targets: 1, NotIndexed: 1})
	log4j := store.IndexedComponent{Ecosystem: "maven", Name: "org.apache:log4j-core", Short: "log4j-core", Version: "2.14.1", PURL: "pkg:x"}
	x := store.ScanIndex{Format: 1, Readable: true, Unchecked: true, Components: []store.IndexedComponent{log4j, {Ecosystem: "npm", Name: "log4j_core%", Short: "log4j_core%", Version: "1", Development: true}},
		Vulnerabilities: []store.IndexedVulnerability{
			{ID: "CVE-1", Names: []string{"cve-1", "ghsa-a"}, Ecosystem: "maven", Component: log4j.Name, Version: "2.14.1", Severity: "critical", Exploited: true, Fixed: []string{"2.15"}},
			{ID: "CVE-2", Names: []string{"cve-2"}, Ecosystem: "maven", Component: log4j.Name, Version: "2.14.1", Severity: "low", Status: "not_affected"}}}
	if err := f.SetIndex(ctx, claim(first.ID, 1), x); err != nil {
		t.Fatal(err)
	}
	claim("", 1)
	claim(first.ID, 2) // a new format
	coverage(all, store.Coverage{Targets: 1, Unchecked: 1})
	second := finished(other, theirs, "{}")
	if err := f.SetIndex(ctx, claim(second.ID, 1), store.ScanIndex{Format: 1, Readable: true, Components: []store.IndexedComponent{log4j}}); err != nil {
		t.Fatal(err)
	}
	coverage(all, store.Coverage{Targets: 2, Unchecked: 1})
	mine := store.Scope{Projects: []string{f.project.ID}}
	coverage(mine, store.Coverage{Targets: 1, Unchecked: 1})
	coverage(store.Scope{}, store.Coverage{})

	components := func(in store.Scope, q store.ComponentQuery, after []string, limit int) (out []string) {
		t.Helper()
		ms, err := f.SearchComponents(ctx, in, q, after, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			out = append(out, m.Project+"/"+m.Target+" "+m.Component)
		}
		return out
	}
	both := []string{"api/svc org.apache:log4j-core", "web/app org.apache:log4j-core"}
	for name, c := range map[string]struct {
		in   store.Scope
		q    store.ComponentQuery
		want []string
	}{
		"short name":       {all, store.ComponentQuery{Name: "LOG4J-core"}, both},
		"full name":        {all, store.ComponentQuery{Name: "org.apache:log4j-core"}, both},
		"wildcard":         {all, store.ComponentQuery{Name: "log4j*"}, append(both[:2:2], "web/app log4j_core%")},
		"not a wildcard":   {all, store.ComponentQuery{Name: "log4j_core%"}, []string{"web/app log4j_core%"}},
		"ecosystem":        {all, store.ComponentQuery{Name: "log4j*", Ecosystem: "npm"}, []string{"web/app log4j_core%"}},
		"versions":         {all, store.ComponentQuery{Name: "log4j*", Versions: []store.PackageVersion{{Ecosystem: "npm", Version: "1"}, {Ecosystem: "maven", Version: "1"}}}, []string{"web/app log4j_core%"}},
		"no version":       {all, store.ComponentQuery{Name: "log4j*", Versions: []store.PackageVersion{}}, nil},
		"one project":      {mine, store.ComponentQuery{Name: "log4j-core"}, both[1:]},
		"no project":       {store.Scope{}, store.ComponentQuery{Name: "log4j-core"}, nil},
		"part of the name": {all, store.ComponentQuery{Name: "log4j"}, nil},
	} {
		if got := components(c.in, c.q, nil, 10); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	page, err := f.SearchComponents(ctx, all, store.ComponentQuery{Name: "log4j*"}, nil, 2)
	if err != nil || len(page) != 2 || page[0].ScanID != second.ID || page[0].ProjectName != "API" || page[0].TargetName != "Service" {
		t.Fatalf("%+v, %v", page, err)
	}
	if rest := components(all, store.ComponentQuery{Name: "log4j*"}, page[0].Key(), 10); len(rest) != 2 {
		t.Errorf("second page: %q", rest)
	}
	if vs, err := f.ComponentVersions(ctx, all, store.ComponentQuery{Name: "log4j*"}, 10); err != nil || !reflect.DeepEqual(vs, []store.PackageVersion{{Ecosystem: "maven", Version: "2.14.1", Count: 2}, {Ecosystem: "npm", Version: "1", Count: 1}}) {
		t.Errorf("versions: %+v, %v", vs, err)
	}

	for name, c := range map[string]struct {
		in   store.Scope
		q    store.VulnerabilityQuery
		want []string
	}{
		"id":          {all, store.VulnerabilityQuery{ID: "cve-1"}, []string{"CVE-1"}},
		"alias":       {all, store.VulnerabilityQuery{ID: "GHSA-A"}, []string{"CVE-1"}},
		"severity":    {all, store.VulnerabilityQuery{Severities: []string{"medium", "low"}}, []string{"CVE-2"}},
		"exploited":   {all, store.VulnerabilityQuery{Exploited: true}, []string{"CVE-1"}},
		"both":        {all, store.VulnerabilityQuery{ID: "CVE-2", Exploited: true}, nil},
		"not visible": {store.Scope{Projects: []string{other.ID}}, store.VulnerabilityQuery{ID: "CVE-1"}, nil},
		"every one":   {mine, store.VulnerabilityQuery{}, []string{"CVE-1", "CVE-2"}},
	} {
		ms, err := f.SearchVulnerabilities(ctx, c.in, c.q, nil, 10)
		var got []string
		for _, m := range ms {
			got = append(got, m.ID)
		}
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	vs, err := f.SearchVulnerabilities(ctx, all, store.VulnerabilityQuery{}, nil, 1)
	if err != nil || len(vs) != 1 || !reflect.DeepEqual(vs[0].Fixed, []string{"2.15"}) {
		t.Fatalf("%+v, %v", vs, err)
	}
	if rest, err := f.SearchVulnerabilities(ctx, all, store.VulnerabilityQuery{}, vs[0].Key(), 10); err != nil || len(rest) != 1 || rest[0].Status != "not_affected" {
		t.Errorf("second page: %+v, %v", rest, err)
	}

	// Another result replaces the previous one; if it is deleted, that one is back.
	third := finished(f.project, f.target, "{}")
	coverage(mine, store.Coverage{Targets: 1, NotIndexed: 1, Unchecked: 1}) // the old index still answers
	if err := f.SetIndex(ctx, claim(third.ID, 1), store.ScanIndex{Format: 1}); err != nil {
		t.Fatal(err)
	}
	coverage(mine, store.Coverage{Targets: 1, NotIndexed: 1}) // not readable
	claim("", 1)
	if err := f.DeleteScan(ctx, f.project.ID, third.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.SetIndex(ctx, claim(first.ID, 1), x); err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, err := f.UpdateProject(ctx, f.project.ID, store.ProjectUpdate{Archived: &yes}, time.Now()); err != nil {
		t.Fatal(err)
	}
	coverage(all, store.Coverage{Targets: 1})
	if got := components(mine, store.ComponentQuery{Name: "log4j-core"}, nil, 10); got != nil {
		t.Errorf("archived: %q", got)
	}
}

func TestSearchCrypto(t *testing.T) {
	f, ctx := scans(t), context.Background()
	sum := strings.Repeat("ab", 32)
	x := store.ScanIndex{Format: 1, Readable: true, NoCryptography: true, Crypto: []store.IndexedCrypto{
		{Type: "algorithm", Name: "RSA-2048", Names: []string{"rsa-2048", "rsa"}, Quantum: "vulnerable", Component: "g:web", Version: "1", Library: "org.bouncycastle:bcprov-jdk18on", LibraryVersion: "1.70", Places: 3},
		{Type: "algorithm", Name: "RSA-2048", Names: []string{"rsa-2048", "rsa"}, Quantum: "vulnerable", Places: 1, Linked: true, Development: true},
		{Type: "algorithm", Name: "MD5", Names: []string{"md5"}, Quantum: "weak", Places: 1},
		{Type: "certificate", Name: "example.org", Algorithm: "RSA-2048", Names: []string{"example.org", "rsa-2048", "rsa"}, Quantum: "vulnerable", Fingerprint: sum, Places: 1}}}
	sc := f.add("x")
	f.claim("l")
	if err := f.FinishScan(ctx, "l", store.ScanOutcome{Status: store.Succeeded, Result: []byte("r")}, f.now); err != nil {
		t.Fatal(err)
	}
	if err := f.SetIndex(ctx, sc, x); err != nil {
		t.Fatal(err)
	}
	all := store.Scope{All: true}
	for name, c := range map[string]struct {
		in   store.Scope
		q    store.CryptoQuery
		want int
	}{
		"family":           {all, store.CryptoQuery{Name: "RSA"}, 3},
		"wildcard":         {all, store.CryptoQuery{Name: "rsa-*"}, 3},
		"part of the name": {all, store.CryptoQuery{Name: "RS"}, 0},
		"type":             {all, store.CryptoQuery{Name: "RSA", Type: "certificate"}, 1},
		"quantum":          {all, store.CryptoQuery{Quantum: "weak"}, 1},
		"fingerprint":      {all, store.CryptoQuery{Fingerprint: strings.ToUpper(sum)}, 1},
		"library":          {all, store.CryptoQuery{Library: "BCPROV-*"}, 1},
		"library, whole":   {all, store.CryptoQuery{Library: "org.bouncycastle:*"}, 1},
		"another library":  {all, store.CryptoQuery{Library: "cprov*"}, 0},
		"not visible":      {store.Scope{}, store.CryptoQuery{Name: "RSA"}, 0},
	} {
		if ms, err := f.SearchCrypto(ctx, c.in, c.q, nil, 10); err != nil || len(ms) != c.want {
			t.Errorf("%s: %+v, %v", name, ms, err)
		}
	}
	page, err := f.SearchCrypto(ctx, all, store.CryptoQuery{Name: "RSA"}, nil, 2)
	if err != nil || len(page) != 2 || !page[0].Linked || !page[0].Development || page[1].Component != "g:web" || page[1].LibraryVersion != "1.70" || page[1].Places != 3 || page[1].ScanID != sc.ID {
		t.Fatalf("%+v, %v", page, err)
	}
	if rest, err := f.SearchCrypto(ctx, all, store.CryptoQuery{Name: "RSA"}, page[1].Key(), 10); err != nil || len(rest) != 1 || rest[0].Fingerprint != sum || rest[0].Algorithm != "RSA-2048" {
		t.Errorf("second page: %+v, %v", rest, err)
	}
	if c, err := f.SearchCoverage(ctx, all, 1); err != nil || c.NoCryptography != 1 {
		t.Errorf("%+v, %v", c, err)
	}
	// What is no longer there is not found any more.
	if err := f.SetIndex(ctx, sc, store.ScanIndex{Format: 1, Readable: true}); err != nil {
		t.Fatal(err)
	}
	if ms, err := f.SearchCrypto(ctx, all, store.CryptoQuery{Name: "RSA"}, nil, 10); err != nil || len(ms) != 0 {
		t.Errorf("%+v, %v", ms, err)
	}
}

func TestTrust(t *testing.T) {
	f, ctx := scans(t), context.Background()
	end := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	cert := store.IndexedTrust{Asset: "k-1", Role: store.TrustCertificate, Key: "aa", Certificate: "cc", Name: "ca", Algorithm: "RSA-2048", Quantum: "vulnerable", Subject: "CN=ca", Issuer: "CN=ca",
		KeyID: "01", IssuerKeyID: "02", CA: true, NotAfter: &end, Location: "ca.pem", Places: 2, Development: true}
	withProof := cert
	withProof.Proof = model.CertificateProof{Key: []byte{1}, Scheme: "ECDSA", Hash: "SHA-256", Digest: []byte{2}, Signature: []byte{3}}
	key := store.IndexedTrust{Asset: "k-2", Role: store.TrustPrivate, Location: "a.key", Places: 1, Encrypted: true}
	x := store.ScanIndex{Format: 1, Readable: true, Trust: []store.IndexedTrust{key, withProof}}
	sc := f.add("x")
	f.claim("l")
	if err := f.FinishScan(ctx, "l", store.ScanOutcome{Status: store.Succeeded, Result: []byte("r")}, f.now); err != nil {
		t.Fatal(err)
	}
	if err := f.SetIndex(ctx, sc, x); err != nil {
		t.Fatal(err)
	}
	all := store.Scope{All: true}
	rows, err := f.Trust(ctx, all, 10)
	if err != nil || len(rows) != 2 || rows[0].ScanID != sc.ID || !rows[0].NotAfter.Equal(end) {
		t.Fatalf("%+v, %v", rows, err)
	}
	rows[0].NotAfter = &end
	if !reflect.DeepEqual(rows[0].IndexedTrust, cert) || !reflect.DeepEqual(rows[1].IndexedTrust, key) {
		t.Errorf("%+v", rows)
	}
	if rows, err := f.Trust(ctx, all, 1); err != nil || len(rows) != 1 {
		t.Errorf("%+v, %v", rows, err)
	}
	if ps, err := f.TrustProofs(ctx, all, []string{"cc", "dd", ""}); err != nil || len(ps) != 1 || !reflect.DeepEqual(ps["cc"], withProof.Proof) {
		t.Errorf("%+v, %v", ps, err)
	}
	// Who cannot see the project sees neither.
	if rows, err := f.Trust(ctx, store.Scope{}, 10); err != nil || len(rows) != 0 {
		t.Errorf("%+v, %v", rows, err)
	}
	if ps, err := f.TrustProofs(ctx, store.Scope{}, []string{"cc"}); err != nil || len(ps) != 0 {
		t.Errorf("%+v, %v", ps, err)
	}
	if err := f.SetIndex(ctx, sc, store.ScanIndex{Format: 1, Readable: true}); err != nil {
		t.Fatal(err)
	}
	if rows, err := f.Trust(ctx, all, 10); err != nil || len(rows) != 0 {
		t.Errorf("what is no longer there: %+v, %v", rows, err)
	}
}
