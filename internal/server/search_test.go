package server

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/jobs"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

func TestSearch(t *testing.T) {
	f := setup(t)
	f.user("root", authz.SystemAdmin)
	ada := f.user("ada", "")
	f.user("bob", "")
	for _, slug := range []string{"a", "b"} {
		p := f.project(slug)
		if slug == "b" {
			if err := f.store.SetMember(ctx, p.ID, ada.ID, authz.Viewer); err != nil {
				t.Fatal(err)
			}
		}
		x, err := f.store.CreateTarget(ctx, store.Target{ProjectID: p.ID, Slug: "x", Name: "X", CreatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.CreateScan(ctx, store.Scan{ProjectID: p.ID, CreatedByKind: authz.KindUser, CreatedAt: time.Now(), TargetID: x.ID, Name: "x", Kind: store.KindGit, GitURL: "https://github.com/a/x"}, store.Quota{Queue: 10}); err != nil {
			t.Fatal(err)
		}
		finish(t, f.store, true)
		sc, err := f.store.ClaimIndex(ctx, jobs.IndexFormat)
		if err != nil {
			t.Fatal(err)
		}
		name := "org.apache:log4j-core"
		if err := f.store.SetIndex(ctx, sc, store.ScanIndex{Format: jobs.IndexFormat, Readable: true, Unchecked: slug == "a",
			Components: []store.IndexedComponent{{Ecosystem: "maven", Name: name, Short: "log4j-core", Version: "2.14.1"}, {Ecosystem: "maven", Name: name, Short: "log4j-core", Version: "2.17.0"},
				{Ecosystem: "npm", Name: "log4j-core", Short: "log4j-core", Version: "latest"}},
			Vulnerabilities: []store.IndexedVulnerability{{ID: "CVE-2021-44228", Names: []string{"cve-2021-44228"}, Ecosystem: "maven", Component: name, Version: "2.14.1", Severity: "critical", Exploited: true, Fixed: []string{"2.15.0"}}},
			Crypto:          []store.IndexedCrypto{{Type: "related-crypto-material", Name: "RSA-2048 private key", Algorithm: "RSA-2048", Names: []string{"rsa"}, Quantum: "vulnerable", Fingerprint: strings.Repeat("0a", 32), Places: 1}},
			NoCryptography:  slug == "a"}); err != nil {
			t.Fatal(err)
		}
	}
	const at = "/api/v1/search/"
	root := f.login("root")
	components := func(token, query string) api.ComponentMatchList {
		t.Helper()
		return call[api.ComponentMatchList](f, token, "GET", at+"components?"+query, "", 200)
	}
	if l := components(root, "name=log4j-core"); len(l.Items) != 6 || l.Coverage != (api.SearchCoverage{Targets: 2, Unchecked: 1, NoCryptography: 1}) || l.NextCursor != "" {
		t.Errorf("%+v", l)
	}
	l := components(root, "name=log4j*&version="+url.QueryEscape("<2.15"))
	if len(l.Items) != 2 || l.NotCompared != 2 || l.Items[0].Project != "a" || l.Items[0].Version != "2.14.1" || l.Items[0].Scan == "" {
		t.Errorf("%+v", l)
	}
	// The other projects do not exist, not even in the counts.
	if l := components(f.login("ada"), "name=log4j-core&version=%3E1"); len(l.Items) != 2 || l.Items[0].Project != "b" || l.NotCompared != 1 || l.Coverage != (api.SearchCoverage{Targets: 1}) {
		t.Errorf("%+v", l)
	}
	if l := components(f.login("bob"), "name=log4j-core"); len(l.Items) != 0 || l.Coverage != (api.SearchCoverage{}) {
		t.Errorf("%+v", l)
	}
	var seen int
	for cursor := ""; ; {
		l := components(root, "name=log4j-core&limit=4&cursor="+cursor)
		seen += len(l.Items)
		if cursor = l.NextCursor; cursor == "" {
			break
		}
	}
	if seen != 6 {
		t.Errorf("%d matches in the pages", seen)
	}
	for _, query := range []string{"id=cve-2021-44228", "severity=critical", "severity=low", "exploited=true"} {
		l := call[api.VulnerabilityMatchList](f, root, "GET", at+"vulnerabilities?limit=1&"+query, "", 200)
		if len(l.Items) != 1 || l.Items[0].Project != "a" || l.Items[0].Fixed[0] != "2.15.0" || l.NextCursor == "" {
			t.Fatalf("%s: %+v", query, l)
		}
		l = call[api.VulnerabilityMatchList](f, root, "GET", at+"vulnerabilities?"+query+"&cursor="+l.NextCursor, "", 200)
		if len(l.Items) != 1 || l.Items[0].Project != "b" || l.NextCursor != "" {
			t.Errorf("%s, second page: %+v", query, l)
		}
	}
	// Which applications share this key?
	colons := strings.TrimSuffix(strings.Repeat("0A:", 32), ":")
	for _, query := range []string{"fingerprint=" + colons, "name=rsa", "type=related-crypto-material", "quantum=vulnerable"} {
		l := call[api.CryptoMatchList](f, root, "GET", at+"crypto?limit=1&"+query, "", 200)
		if len(l.Items) != 1 || l.Items[0].Project != "a" || l.Items[0].Algorithm != "RSA-2048" || l.NextCursor == "" || l.Coverage.NoCryptography != 1 {
			t.Fatalf("%s: %+v", query, l)
		}
		l = call[api.CryptoMatchList](f, root, "GET", at+"crypto?"+query+"&cursor="+l.NextCursor, "", 200)
		if len(l.Items) != 1 || l.Items[0].Project != "b" || l.NextCursor != "" {
			t.Errorf("%s, second page: %+v", query, l)
		}
	}
	if l := call[api.CryptoMatchList](f, f.login("ada"), "GET", at+"crypto?name=rsa", "", 200); len(l.Items) != 1 || l.Items[0].Project != "b" || l.Coverage.NoCryptography != 0 {
		t.Errorf("%+v", l)
	}
	for _, bad := range []string{"crypto", "crypto?name=*", "crypto?type=key", "crypto?quantum=safe", "crypto?fingerprint=0a", "crypto?fingerprint=" + strings.Repeat("zz", 32), "crypto?library=*", "crypto?name=a&cursor=W10", "components", "components?name=**", "components?name=a%00", "components?name=a&version=%3C", "components?name=a&cursor=W10",
		"components?name=a&cursor=!", "components?name=a&limit=0", "vulnerabilities", "vulnerabilities?exploited=false", "vulnerabilities?exploited=1", "vulnerabilities?severity=urgent", "vulnerabilities?id=%FF", "vulnerabilities?id=a&cursor=W10"} {
		f.refused(root, "GET", at+bad, "", 400, "invalid_request")
	}
}

func TestTrustMap(t *testing.T) {
	f := setup(t)
	f.user("root", authz.SystemAdmin)
	ada := f.user("ada", "")
	for _, slug := range []string{"a", "b", "c"} {
		p := f.project(slug)
		if slug != "a" {
			if err := f.store.SetMember(ctx, p.ID, ada.ID, authz.Viewer); err != nil {
				t.Fatal(err)
			}
		}
		x, err := f.store.CreateTarget(ctx, store.Target{ProjectID: p.ID, Slug: "x", Name: "X", CreatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.CreateScan(ctx, store.Scan{ProjectID: p.ID, CreatedByKind: authz.KindUser, CreatedAt: time.Now(), TargetID: x.ID, Name: "x", Kind: store.KindGit, GitURL: "https://github.com/a/x"}, store.Quota{Queue: 10}); err != nil {
			t.Fatal(err)
		}
		finish(t, f.store, true)
		sc, err := f.store.ClaimIndex(ctx, jobs.IndexFormat)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.SetIndex(ctx, sc, store.ScanIndex{Format: jobs.IndexFormat, Readable: true, Trust: []store.IndexedTrust{
			{Asset: "k", Role: store.TrustPrivate, Key: strings.Repeat("0a", 32), Algorithm: "RSA-2048", Quantum: "vulnerable", Location: "a.key", Places: 1}}}); err != nil {
			t.Fatal(err)
		}
	}
	get := func(token, query string) api.TrustMap {
		t.Helper()
		return call[api.TrustMap](f, token, "GET", "/api/v1/trust"+query, "", 200)
	}
	root := f.login("root")
	if m := get(root, ""); len(m.Groups) != 1 || len(m.Groups[0].Keys[0].Holders) != 3 || !m.Groups[0].Keys[0].Shared || !m.EveryProject || m.Coverage.Targets != 3 {
		t.Errorf("%+v", m)
	}
	if m := get(root, "?project=b&all=true&fingerprint="+strings.ToUpper(strings.Repeat("0a", 32))); len(m.Groups) != 1 {
		t.Errorf("%+v", m)
	}
	// Who cannot see a project does not know that it has the key too.
	token := f.login("ada")
	if m := get(token, ""); len(m.Groups) != 1 || len(m.Groups[0].Keys[0].Holders) != 2 || m.EveryProject || m.Coverage.Targets != 2 {
		t.Errorf("%+v", m)
	}
	f.refused(token, "GET", "/api/v1/trust?project=a", "", 404, "not_found")
	f.refused(token, "GET", "/api/v1/trust?project=zz", "", 404, "not_found")
	for _, bad := range []string{"all=1", "fingerprint=0a", "project=%00"} {
		f.refused(root, "GET", "/api/v1/trust?"+bad, "", 400, "invalid_request")
	}
}
