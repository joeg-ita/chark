package table

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

func write(t *testing.T, s *model.Scan) string {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := p.(plugin.Reporter)
	if r.Name() != Name || !plugin.IsOffline(p) || r.Formats()[0] != Format {
		t.Errorf("name %q, formats %v", r.Name(), r.Formats())
	}
	var buf bytes.Buffer
	if err := r.Write(context.Background(), s, Format, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestWrite(t *testing.T) {
	s := testutil.SampleScan()
	s.Component("c-lib").Locations = append(s.Component("c-lib").Locations, "other.jar", "third.jar")
	out := write(t, s)
	for _, want := range []string{"org.apache.logging.log4j:log4j-core", "2.14.1", "(+2)", "3 components in app.ear"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "mystery" && (f[1] != "-" || f[3] != "-") {
			t.Errorf("missing values not shown as -: %q", l)
		}
	}
	if strings.Contains(out, "warnings") {
		t.Errorf("warnings shown without any:\n%s", out)
	}
}

func TestCrypto(t *testing.T) {
	s := testutil.AddCrypto(testutil.SampleScan())
	out := write(t, s)
	for _, want := range []string{"AES-256-GCM ", "1 certificates, 1 keys", "2026-01-01 (expired)", "PKCS#12", "opened with the default password", "TLS 1.3",
		"5 algorithms (1 more offered by libraries, use not seen), 1 protocols, 1 certificates (1 expired), 1 private keys"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	s.PQC = &model.PQC{Assets: []model.PQCAsset{{Asset: "k-cert", Quantum: "vulnerable"}, {Asset: "k-tls", Quantum: "vulnerable", Linked: true}}}
	if out := write(t, s); !strings.Contains(out, "post-quantum: 1 of these") {
		t.Errorf("no post-quantum summary in:\n%s", out)
	}
	if strings.Contains(out, "\nMD5") {
		t.Errorf("an algorithm that is only offered is shown as used:\n%s", out)
	}
	for i := range 30 {
		c := *s.Asset("k-cert").Certificate
		s.CryptoAssets = append(s.CryptoAssets, &model.CryptoAsset{ID: fmt.Sprint(i), AssetType: model.AssetCertificate, Name: "a\x1b[31m\nb", Certificate: &c})
	}
	for i := range 5 {
		id := fmt.Sprint("u", i)
		s.Components = append(s.Components, &model.Component{ID: id, Name: id})
		s.Relationships = append(s.Relationships, model.Relationship{From: id, To: "k-gcm", Type: model.RelUses})
	}
	out = write(t, s)
	if !strings.Contains(out, "… 11 more certificates") || !strings.Contains(out, "u0, u1, u2, +3") || strings.Contains(out, "\x1b") {
		t.Errorf("output:\n%s", out)
	}
}

func TestWarningsAreLimited(t *testing.T) {
	s := testutil.SampleScan()
	for i := range 12 {
		s.Warn("java", fmt.Sprintf("f%d", i), "broken\nstack trace")
	}
	out := write(t, s)
	if !strings.Contains(out, "12 warnings:") || !strings.Contains(out, "2 more") {
		t.Errorf("output:\n%s", out)
	}
	if strings.Contains(out, "f10") || strings.Contains(out, "stack trace") {
		t.Errorf("warnings not shortened:\n%s", out)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteErrorAndUnknownOption(t *testing.T) {
	if err := (reporter{}).Write(context.Background(), testutil.SampleScan(), Format, brokenWriter{}); err == nil {
		t.Error("write error ignored")
	}
	if _, err := Factory(map[string]any{"nope": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}

func TestStatus(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	s.Vulnerabilities[0].Affects[0].Assessment = &model.Assessment{Status: "not_affected", Justification: "vulnerable_code_not_present"}
	s.Vulnerabilities[1].Affects[0].Linked = []string{"a.F"}
	out := write(t, s)
	for _, want := range []string{"not affected: vulnerable code not present", "vulnerable code linked", "1 vulnerabilities: 1 unknown, 1 more that do not affect it"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

func TestVulnerabilities(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	s.Vulnerabilities[1].Affects = append(s.Vulnerabilities[1].Affects, model.Affected{Component: "gone"})
	out := write(t, s)
	for _, want := range []string{"CVE-2021-44228", "94.5%", "2.15.0", "mystery (dev)", "2 vulnerabilities: 1 critical, 1 unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	s.Vulnerabilities = nil
	if out := write(t, s); !strings.Contains(out, "no known vulnerabilities (without data for: npm)") {
		t.Errorf("no vulnerabilities:\n%s", out)
	}
	if out := write(t, testutil.SampleScan()); strings.Contains(out, "vulnerabilities") {
		t.Errorf("not looked for:\n%s", out)
	}
}

// What was not checked never looks like what is fine.
func TestUnchecked(t *testing.T) {
	for want, db := range map[string]model.VulnDB{
		"no known vulnerabilities\n":                                                                                                     {},
		"vulnerabilities not checked: no component to compare was found":                                                                 {NoneChecked: true},
		"vulnerabilities not checked: the exact name or version of the 2 components is not known":                                        {NoneChecked: true, UncheckedComponents: 2},
		"no known vulnerabilities in the components checked (without data for: npm), but 2 were not: their exact name or version is not": {UncheckedComponents: 2, Unchecked: []string{"npm"}},
	} {
		s := testutil.SampleScan()
		s.Vulnerabilities, s.Metadata.VulnDB = nil, &db
		if out := write(t, s); !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	s := testutil.SampleScan()
	s.Metadata.VulnDB = &model.VulnDB{}
	s.Vulnerabilities = []*model.Vulnerability{{ID: "CVE-2021-44228", Severity: model.SeverityCritical, Affects: []model.Affected{{Component: "c-lib"}}}}
	c := s.Component("c-lib")
	c.Scope, c.Properties = model.ScopeExcluded, map[string]string{model.PropTest: "true"}
	if out := write(t, s); !strings.Contains(out, " (test)") || strings.Contains(out, " (dev)") {
		t.Error(out)
	}
	s.Metadata.VulnDB.UncheckedComponents = 3
	if out := write(t, s); !strings.Contains(out, "3 components were not checked") {
		t.Error(out)
	}
}
