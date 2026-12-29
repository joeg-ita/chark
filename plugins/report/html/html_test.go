package html

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	nethtml "golang.org/x/net/html"

	"github.com/joeg-ita/chark/internal/pqc"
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
	if r.Name() != Name || !plugin.IsOffline(p) {
		t.Errorf("name %q", r.Name())
	}
	var b bytes.Buffer
	if err := r.Write(context.Background(), s, r.Formats()[0], &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestWrite(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.AddCrypto(testutil.SampleScan()))
	s.Asset("k-key").Evidence = append(s.Asset("k-key").Evidence, make([]model.Evidence, 5)...)
	s.Asset("k-gcm").Evidence[0].Context = model.EvidenceLinked
	s.Components = append(s.Components, &model.Component{ID: "bc", Ecosystem: "maven", Group: "org.bouncycastle", Name: "bcprov-jdk18on", Version: "1.70"})
	s.PQC = pqc.Assess(s, pqc.Builtin())
	out := write(t, s)
	for _, want := range []string{"<h1>app.ear</h1>", "Post-quantum migration plan", "https://doi.org/10.6028/NIST.IR.8547", "com.example:web 1.0", "1.79: ML-KEM-512", "expires 2026-01-01",
		"CVE-2021-44228", "1 critical", "Without data for: npm", "2.15.0", "6 places in all", "linked only", "ML-DSA-87"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(out, "<script") || strings.Contains(out, "ZgotmplZ") {
		t.Error("a script, or a value refused by the template")
	}
}

func TestStatus(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	for i := range s.Vulnerabilities {
		for j := range s.Vulnerabilities[i].Affects {
			s.Vulnerabilities[i].Affects[j].Assessment = &model.Assessment{Status: "fixed"}
		}
	}
	if out := write(t, s); !strings.Contains(out, "<small>(fixed)</small>") || !strings.Contains(out, "<p>2 that do not affect it</p>") {
		t.Errorf("no status in:\n%s", out)
	}
}

// The names come from files that anyone can have made.
func TestEscaping(t *testing.T) {
	const evil = `<img src=x onerror=alert(1)>"'`
	s := testutil.AddVulnerabilities(testutil.AddCrypto(testutil.SampleScan()))
	s.Metadata.Target.Name = evil
	for _, c := range s.Components {
		c.Name, c.Version, c.Group, c.Licenses, c.Locations = evil, evil, evil, []string{evil}, []string{evil}
	}
	for _, a := range s.CryptoAssets {
		a.Name = evil
		for i := range a.Evidence {
			a.Evidence[i].Location, a.Evidence[i].Symbol = evil, evil
		}
	}
	for _, v := range s.Vulnerabilities {
		v.Summary, v.URL, v.Severity = evil, "javascript:alert(1)", evil
	}
	s.Warn("x", evil, evil)
	s.PQC = pqc.Assess(s, pqc.Builtin())
	root, err := nethtml.Parse(strings.NewReader(write(t, s)))
	if err != nil {
		t.Fatal(err)
	}
	for n := range root.Descendants() {
		if n.Data == "img" || n.Data == "script" {
			t.Errorf("element %s from the data", n.Data)
		}
		for _, a := range n.Attr {
			if strings.HasPrefix(a.Key, "on") || a.Key == "href" && strings.HasPrefix(a.Val, "javascript:") {
				t.Errorf("attribute %+v from the data", a)
			}
		}
	}
}

func TestEmpty(t *testing.T) {
	out := write(t, testutil.SampleScan())
	for _, want := range []string{"They were not looked for", "No use of cryptography was found"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(out, "Post-quantum") {
		t.Error("a plan without an assessment")
	}
	s := testutil.SampleScan()
	s.Metadata.VulnDB = &model.VulnDB{}
	s.PQC = pqc.Assess(s, pqc.Builtin())
	if out = write(t, s); !strings.Contains(out, "None known") || !strings.Contains(out, "Nothing that is surely used") {
		t.Error("empty results")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
	if err := (reporter{}).Write(context.Background(), s, Format, broken{}); err == nil {
		t.Error("write error lost")
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestRechecked(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	if strings.Contains(write(t, s), "checked again") {
		t.Error("it was never checked again")
	}
	at := s.Metadata.StartedAt.AddDate(0, 0, 3)
	s.Metadata.RecheckedAt = &at
	if out := write(t, s); !strings.Contains(out, "Scanned on 2026-12-01") || !strings.Contains(out, "vulnerabilities checked again on 2026-12-04") {
		t.Error("the two dates are not there")
	}
}

func TestUnchecked(t *testing.T) {
	for want, db := range map[string]model.VulnDB{"2 components were not checked": {UncheckedComponents: 2, NoneChecked: true}, "No component to compare was found": {NoneChecked: true}} {
		s := testutil.SampleScan()
		s.Metadata.VulnDB = &db
		if out := write(t, s); !strings.Contains(out, want) {
			t.Errorf("no %q", want)
		}
	}
}
