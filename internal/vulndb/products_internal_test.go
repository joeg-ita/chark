package vulndb

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
)

func TestReadProducts(t *testing.T) {
	l := products()
	if len(l.entries) < 200 || l.byPackage["curl"] != l.byPackage["libcurl"] || l.byCPE[`cryptopp:crypto\+\+`] != l.byPackage["cryptopp"] || l.byPackage["krb5"].Prefix != "5-" {
		t.Errorf("%d products", len(l.entries))
	}
	for what, doc := range map[string]string{
		"not YAML": "products: [", "unknown key": "products: [{packages: [a], cpe: [a:b], x: 1}]", "no cpe": "products: [{packages: [a]}]",
		"package twice": "products: [{packages: [a], cpe: [a:b]}, {packages: [a], cpe: [a:c]}]", "cpe twice": "products: [{packages: [a], cpe: [a:b]}, {packages: [b], cpe: [a:b]}]",
	} {
		if _, err := readProducts([]byte(doc)); err == nil || !strings.Contains(err.Error(), "products.yaml") {
			t.Errorf("%s: %v", what, err)
		}
	}
	// What is taken from the NVD depends on each field.
	digest := func(doc string) string {
		l, err := readProducts([]byte("products: [{" + doc + "}]"))
		if err != nil {
			t.Fatal(err)
		}
		return l.entries["a"]
	}
	if a := digest("packages: [a], cpe: [a:b]"); a != digest("cpe: [a:b], packages: [a]") || a == digest("packages: [a], cpe: [a:c]") || a == digest("packages: [a], cpe: [a:b], called: [A]") {
		t.Error("digest of an entry")
	}
}

func TestSplitCPE(t *testing.T) {
	got := splitCPE(`cpe:2.3:a:x\:y:crypto\+\+:1.0:*:*:*:*:*:*:*`)
	if len(got) != 13 || got[3] != `x\:y` || got[4] != `crypto\+\+` || got[5] != "1.0" {
		t.Errorf("%q", got)
	}
}

func TestAbout(t *testing.T) {
	for text, want := range map[string]string{
		"libxml2 through 2.12 has a flaw": "libxml2", "When curl is built with GnuTLS, it fails": "libcurl gnutls", "A flaw was found in GNOME libsoup": "libsoup",
		"Allocation of resources without limits or throttling vulnerability in Apache Thrift": "thrift", "rust-openssl provides bindings": "", "libxml2-python is another": "",
		"A tool that keeps the personal data of its users in a file of the kind that is used by SQLite.": "", "OpenSSL and OpenSSL": "openssl", "": "",
		"Exiv2 is a library": "exiv2", "SQLite before 3.55.0 contains a flaw": "sqlite3",
	} {
		var got []string
		for _, p := range products().about(text) {
			got = append(got, p.name())
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: %v, want %s", text, got, want)
		}
	}
}

func TestNVDProducts(t *testing.T) {
	conf := func(matches ...string) string {
		return `{"id":"CVE-1","published":"2021-03-25T15:15:13.450","descriptions":[{"lang":"es","value":"no"},{"lang":"en","value":"Some  text"}],"configurations":[{"nodes":[{"cpeMatch":[` + strings.Join(matches, ",") + `]}]}]}`
	}
	cpe := func(product, version, update, target, bounds string) string {
		return `{"vulnerable":true,"criteria":"cpe:2.3:a:` + product + `:` + version + `:` + update + `:*:*:*:` + target + `:*:*"` + bounds + `}`
	}
	ssl := func(version, update string) string { return cpe("openssl:openssl", version, update, "*", "") }
	for what, c := range map[string]struct {
		doc     string
		product string
		want    *Advisory // only what is affected
	}{
		"ranges": {conf(cpe("openssl:openssl", "*", "*", "*", `,"versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1k"`), cpe("openssl:openssl", "*", "*", "*", `,"versionStartIncluding":"1.1.1","versionEndExcluding":"1.1.1k"`),
			cpe("openssl:openssl", "*", "*", "*", `,"versionStartExcluding":"3.0","versionEndIncluding":"3.0.8"`)),
			"openssl", &Advisory{Ranges: [][]Event{{{Introduced: "1.1.1"}, {Fixed: "1.1.1k"}}, {{After: "3.0"}, {LastAffected: "3.0.8"}}}}},
		"every version":       {conf(ssl("*", "*")), "openssl", &Advisory{Ranges: [][]Event{{{Introduced: "0"}}}}},
		"versions":            {conf(ssl("1.0.2", "beta1"), ssl("1.0.2", "beta1"), ssl("1.0.1", "a"), ssl("1.0.0", "2"), ssl("0.9", "-")), "openssl", &Advisory{Versions: []string{"1.0.2-beta1", "1.0.1a", "1.0.0-2", "0.9"}}},
		"two names":           {conf(cpe("haxx:curl", "7.1", "*", "*", ""), cpe("haxx:libcurl", "7.2", "*", "*", "")), "libcurl", &Advisory{Versions: []string{"7.1", "7.2"}}},
		"a prefix":            {conf(cpe("mit:kerberos_5", "5-1.6", "*", "*", "")), "krb5", &Advisory{Versions: []string{"1.6"}}},
		"escaped":             {conf(cpe(`cryptopp:crypto\\+\\+`, `8.0\\+1`, "*", "*", "")), "cryptopp", &Advisory{Versions: []string{"8.0+1"}}},
		"versions not known":  {conf(ssl("-", "*"), ssl("cvs", "*"), cpe("openssl:openssl", "*", "*", "*", `,"versionEndExcluding":"a3a4fe"`)), "openssl", &Advisory{Pending: true}},
		"some known":          {conf(ssl("-", "*"), ssl("1.0", "*")), "openssl", &Advisory{Versions: []string{"1.0"}}},
		"another language":    {conf(cpe("grpc:grpc", "1.0", "*", "node.js", "")), "grpc", nil},
		"not vulnerable":      {conf(strings.Replace(ssl("1.0", "*"), "true", "false", 1)), "openssl", nil},
		"hardware":            {conf(strings.Replace(ssl("1.0", "*"), ":a:", ":h:", 1)), "openssl", nil},
		"short name":          {conf(`{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:1.0"}`), "openssl", nil},
		"another product":     {conf(cpe("a:b", "1.0", "*", "*", "")), "openssl", nil},
		"rejected":            {strings.Replace(conf(ssl("1.0", "*")), `{"id"`, `{"vulnStatus":"Rejected","id"`, 1), "openssl", nil},
		"not analyzed":        {`{"id":"CVE-1","descriptions":[{"lang":"en","value":"A flaw in OpenSSL"}]}`, "openssl", &Advisory{Pending: true, Summary: "A flaw in OpenSSL"}},
		"analyzed, only text": {strings.Replace(conf(cpe("a:b", "1.0", "*", "*", "")), "Some", "OpenSSL", 1), "openssl", nil},
	} {
		var n nvdCVE
		if err := json.Unmarshal([]byte(`{"cve":`+c.doc+`}`), &n); err != nil {
			t.Fatal(what, err)
		}
		got := n.products()[c.product]
		if c.want == nil {
			if got != nil {
				t.Errorf("%s: %+v", what, got)
			}
			continue
		}
		c.want.ID = "CVE-1"
		if c.want.Summary == "" {
			c.want.Summary = "Some text"
			if got != nil && (got.Published == nil || got.Published.Year() != 2021) {
				t.Errorf("%s: published %v", what, got.Published)
			}
		}
		if got != nil {
			got.Published = nil
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n%+v\n%+v", what, got, c.want)
		}
	}
}

func TestAfter(t *testing.T) {
	a := Advisory{Ranges: [][]Event{{{After: "3.0"}, {Fixed: "3.0.8"}}}}
	for v, want := range map[string]bool{"2.9": false, "3.0": false, "3.0.1": true, "3.0.8": false} {
		if hit, fixed, err := a.affects("conan", v); hit != want || err != nil || hit && !slices.Equal(fixed, []string{"3.0.8"}) {
			t.Errorf("%s: %v, %v, %v", v, hit, fixed, err)
		}
	}
}

func TestPending(t *testing.T) {
	s := model.New()
	var about []*Advisory
	for _, id := range []string{"CVE-2024-9", "CVE-2026-1", "CVE-2026-100", "CVE-2025-7", "CVE-2023-1", "CVE-2022-1"} {
		about = append(about, &Advisory{ID: id, Pending: true})
	}
	pending(s, &pkg{name: "product:x", label: "x", version: "1"}, append(about, &Advisory{ID: "CVE-2027-1"}))
	pending(s, &pkg{name: "y"}, []*Advisory{{ID: "CVE-1"}})
	if w := s.Metadata.Warnings; len(w) != 1 || !strings.HasSuffix(w[0].Message, ": CVE-2026-100, CVE-2026-1, CVE-2025-7, CVE-2024-9, CVE-2023-1 and 1 more") || !strings.HasPrefix(w[0].Message, "x 1 ") {
		t.Errorf("%+v", w)
	}
}
