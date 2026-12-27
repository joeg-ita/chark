package diff

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

func sample() *model.Scan {
	s := testutil.AddVulnerabilities(testutil.AddCrypto(testutil.SampleScan()))
	s.PQC = pqc.Assess(s, pqc.Builtin())
	return s
}

func TestSame(t *testing.T) {
	a, b := sample(), sample()
	b.Component("root").Name = "app-2.ear" // the name of the target and the places do not count
	b.Component("c-lib").Locations = []string{"elsewhere"}
	d := Compare(a, b)
	if len(d.Components)+len(d.Vulnerabilities)+len(d.Cryptography) != 0 || !slices.Equal(d.Unchecked, []string{"npm"}) || len(d.Notes) != 1 {
		t.Errorf("%+v", d)
	}
	if d.Components == nil || d.Vulnerabilities == nil || d.Cryptography == nil {
		t.Error("null instead of an empty list")
	}
}

func TestComponents(t *testing.T) {
	a, b := sample(), sample()
	b.Component("c-lib").Version = "2.17.1"
	b.Component("c-nopurl").Name = "other"
	b.Components = append(b.Components, &model.Component{ID: "copy", Ecosystem: "maven", Group: "com.example", Name: "web", Version: "1.0"},
		&model.Component{ID: "two", Ecosystem: "maven", Group: "com.example", Name: "web", Version: "0.9"})
	want := []api.ComponentChange{
		{Change: "changed", Ecosystem: "maven", Name: "com.example:web", From: []string{"1.0"}, To: []string{"0.9", "1.0"}},
		{Change: "changed", Ecosystem: "maven", Name: "org.apache.logging.log4j:log4j-core", From: []string{"2.14.1"}, To: []string{"2.17.1"}},
		{Change: "added", Name: "other", Development: true, From: []string{}, To: []string{""}},
		{Change: "removed", Name: "mystery", Development: true, From: []string{""}, To: []string{}},
	}
	got := Compare(a, b).Components
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for _, w := range want {
		if !slices.ContainsFunc(got, func(c api.ComponentChange) bool { return reflect.DeepEqual(c, w) }) {
			t.Errorf("no %+v in %+v", w, got)
		}
	}
}

func summary(d *api.ScanDiff) string {
	var out []string
	for _, v := range d.Vulnerabilities {
		out = append(out, v.Change+" "+v.ID+" "+v.Component+" "+v.Version+" "+v.Cause)
	}
	return strings.Join(out, "; ")
}

func TestVulnerabilities(t *testing.T) {
	const log4j = " org.apache.logging.log4j:log4j-core "
	a, b := sample(), sample()
	// Fixed by an upgrade.
	b.Component("c-lib").Version = "2.17.1"
	b.Vulnerabilities = b.Vulnerabilities[1:]
	if got := summary(Compare(a, b)); got != "resolved CVE-2021-44228"+log4j+"2.14.1 components" {
		t.Error(got)
	}
	if d := Compare(b, a).Vulnerabilities; len(d) != 1 || d[0].Change != "new" || !d[0].Exploited || d[0].Severity != "critical" || !slices.Equal(d[0].Fixed, []string{"2.15.0"}) {
		t.Errorf("%+v", d)
	}
	// Published between the scans of the same thing.
	b = sample()
	b.Vulnerabilities = b.Vulnerabilities[1:]
	if got := summary(Compare(b, a)); got != "new CVE-2021-44228"+log4j+"2.14.1 data" {
		t.Error(got)
	}
	if got := summary(Compare(a, b)); got != "resolved CVE-2021-44228"+log4j+"2.14.1 data" {
		t.Error(got)
	}
	// The CVE was assigned later, and the exploitation was not known.
	b = sample()
	b.Vulnerabilities[0].ID, b.Vulnerabilities[0].Aliases, b.Vulnerabilities[0].Exploited = "GHSA-jfh8-c2jp-5v3q", nil, nil
	if got := summary(Compare(b, a)); got != "exploited CVE-2021-44228"+log4j+"2.14.1 data" {
		t.Error(got)
	}
	if got := summary(Compare(a, b)); got != "" {
		t.Error(got)
	}
	b.Metadata.VulnDB.Unchecked = []string{"kev", "npm"}
	if got := summary(Compare(b, a)); got != "" {
		t.Errorf("exploitation without data: %s", got)
	}
	// Without data for an ecosystem nothing is new or resolved there.
	b = sample()
	b.Vulnerabilities, b.Metadata.VulnDB.Unchecked = nil, []string{"maven"}
	if got := summary(Compare(b, a)); got != "new OSV-2026-1 mystery  data" {
		t.Error(got)
	}
	b.Metadata.VulnDB = nil
	if d := Compare(b, a); len(d.Vulnerabilities) != 0 || !slices.Contains(d.Unchecked, NoVulnerabilities) || len(d.Notes) != 1 {
		t.Errorf("%+v", d)
	}
	// A copy that is only for development does not hide the other.
	b = sample()
	b.Components = append(b.Components, &model.Component{ID: "dev", Ecosystem: "maven", Group: "org.apache.logging.log4j", Name: "log4j-core", Version: "2.14.1", Scope: "excluded"})
	v := b.Vulnerabilities[0]
	v.Affects = append([]model.Affected{{Component: "dev"}, {Component: "gone"}}, v.Affects...)
	a.Vulnerabilities = nil
	if d := Compare(a, b).Vulnerabilities; d[0].Development || !d[2].Development && !d[1].Development {
		t.Errorf("%+v", d)
	}
}

func TestCryptography(t *testing.T) {
	a, b := sample(), sample()
	md5 := *b.Asset("k-md5")
	md5.ID, md5.Evidence = "k-md5-used", b.Asset("k-gcm").Evidence
	b.CryptoAssets = append(b.CryptoAssets, &md5)
	b.Relationships = append(b.Relationships, model.Relationship{From: "root", To: "k-md5-used", Type: model.RelUses}, model.Relationship{From: "c-lib", To: "k-md5-used", Type: model.RelUses})
	b.PQC = pqc.Assess(b, pqc.Builtin())
	d := Compare(a, b).Cryptography
	if len(d) != 2 || !d[0].Regression || !d[0].Target || d[0].Asset != "MD5" || d[0].Quantum != "weak" || d[1].Component != "org.apache.logging.log4j:log4j-core" {
		t.Errorf("%+v", d)
	}
	if d := Compare(b, a).Cryptography; len(d) != 2 || d[0].Change != "removed" || d[0].Regression {
		t.Errorf("%+v", d)
	}
	// Only linked is not a regression; used after it was only linked is.
	linked := sample()
	md5.Evidence = []model.Evidence{{Location: "x", Context: model.EvidenceLinked}}
	copied := md5
	linked.CryptoAssets = append(linked.CryptoAssets, &copied)
	linked.Relationships = append(linked.Relationships, model.Relationship{From: "root", To: "k-md5-used", Type: model.RelUses})
	linked.PQC = pqc.Assess(linked, pqc.Builtin())
	if d := Compare(a, linked).Cryptography; len(d) != 1 || d[0].Regression || !d[0].Linked {
		t.Errorf("%+v", d)
	}
	if d := Compare(linked, b).Cryptography; len(d) != 2 || !d[0].Regression || !d[1].Regression {
		t.Errorf("%+v", d)
	}
	// A renewed certificate is the same.
	b = sample()
	for _, x := range b.CryptoAssets {
		if x.ID == "k-cert" {
			x.Certificate.SHA256 = "other"
		}
	}
	if d := Compare(a, b).Cryptography; len(d) != 0 {
		t.Errorf("%+v", d)
	}
}

func TestDifferentScans(t *testing.T) {
	a, b := sample(), sample()
	b.Metadata.Plugins = []model.PluginInfo{{Name: "npm", Kinds: []string{"cataloger"}}, {Name: "table", Kinds: []string{"reporter"}}}
	if d := Compare(a, b); len(d.Notes) != 2 || !strings.Contains(d.Notes[1], "npm") || slices.Contains(d.Unchecked, NoCryptography) {
		t.Errorf("%+v", d)
	}
	b.Metadata.Plugins = []model.PluginInfo{{Name: "java-crypto", Kinds: []string{"crypto-detector"}}}
	if d := Compare(a, b); !slices.Contains(d.Unchecked, NoCryptography) {
		t.Errorf("%+v", d)
	}
	b.PQC = nil
	if d := Compare(b, a); !slices.Contains(d.Unchecked, NoCryptography) || len(d.Notes) != 3 {
		t.Errorf("%+v", d)
	}
}
