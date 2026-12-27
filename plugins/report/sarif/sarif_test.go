package sarif

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

const schema = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

func write(t *testing.T, s *model.Scan) run {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := p.(plugin.Reporter)
	if r.Name() != Name || !plugin.IsOffline(p) || len(r.Formats()) != 1 || r.Formats()[0] != Format {
		t.Errorf("name %q, formats %v", r.Name(), r.Formats())
	}
	var buf bytes.Buffer
	if err := r.Write(context.Background(), s, Format, &buf); err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "testdata", schema, buf.Bytes())
	var doc document
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Runs[0]
}

func TestVulnerabilities(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	s.Warn("java", "a b.jar", "broken")
	for i := range 20 {
		s.Component("c-lib").Locations = append(s.Component("c-lib").Locations, strings.Repeat("x", i+1)+" y:z.jar")
	}
	r := write(t, s)
	rules := r.Tool.Driver.Rules
	if len(rules) != 2 || rules[0].ID != "CVE-2021-44228" || rules[0].Properties.SecuritySeverity != "10.0" || rules[0].Config.Level != "error" || rules[1].Short.Text != "OSV-2026-1" || rules[1].Properties.SecuritySeverity != "" {
		t.Errorf("rules: %+v", rules)
	}
	if len(r.Results) != 3 {
		t.Fatalf("results: %+v", r.Results)
	}
	log4j := r.Results[0]
	if want := "org.apache.logging.log4j:log4j-core 2.14.1 is affected by CVE-2021-44228 (critical): Remote code injection in Log4j. It is known to be exploited. Fixed in 2.15.0."; log4j.Message.Text != want {
		t.Errorf("message %q", log4j.Message.Text)
	}
	if len(log4j.Locations) != 10 || log4j.Locations[0].Physical.Artifact.URI != "app.ear%21/web.war%21/WEB-INF/lib/log4j-core-2.14.1.jar" && log4j.Locations[0].Physical.Artifact.URI != "app.ear!/web.war!/WEB-INF/lib/log4j-core-2.14.1.jar" {
		t.Errorf("locations: %+v", log4j.Locations)
	}
	if u := log4j.Locations[1].Physical.Artifact.URI; u != "./x%20y:z.jar" {
		t.Errorf("a name that looks like a scheme: %q", u)
	}
	if dev := r.Results[1]; dev.Level != "note" || !strings.Contains(dev.Message.Text, "Only used for development") {
		t.Errorf("development dependency: %+v", dev)
	}
	if n := r.Invocations[0].Notifications; len(n) != 2 || n[1].Message.Text != "a b.jar: broken" {
		t.Errorf("notifications: %+v", n)
	}

	// The finding stays the same when the version changes and the vulnerability does not.
	s.Component("c-lib").Version = "2.14.0"
	if again := write(t, s).Results[0]; again.Fingerprints["charkVulnerability/v1"] != log4j.Fingerprints["charkVulnerability/v1"] {
		t.Error("the fingerprint depends on the version")
	}
}

// What does not affect the target is there, but suppressed.
func TestSuppressions(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	s.Vulnerabilities[0].Affects[0].Assessment = &model.Assessment{Status: "not_affected", Justification: "vulnerable_code_not_present", Statement: "Not there."}
	s.Vulnerabilities[1].Affects[0].Linked = []string{"a.F"}
	got := write(t, s).Results
	if len(got[0].Suppressions) != 1 || got[0].Suppressions[0].Justification != "not affected: vulnerable code not present. Not there." ||
		got[1].Suppressions != nil || !strings.Contains(got[1].Message.Text, "vulnerable code linked") {
		t.Errorf("%+v", got)
	}
}

func TestWithoutDatabase(t *testing.T) {
	r := write(t, testutil.SampleScan())
	if len(r.Results) != 0 || len(r.Invocations[0].Notifications) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestLevels(t *testing.T) {
	for sev, want := range map[string][2]string{model.SeverityCritical: {"error", "9.0"}, model.SeverityHigh: {"error", "7.0"}, model.SeverityMedium: {"warning", "4.0"},
		model.SeverityLow: {"note", "0.1"}, model.SeverityUnknown: {"warning", ""}} {
		v := &model.Vulnerability{Severity: sev}
		if got := [2]string{levelOf(sev), score(v)}; got != want {
			t.Errorf("%s: %v, want %v", sev, got, want)
		}
	}
}

// TestValidateFile validates an external document: CHARK_VALIDATE_SARIF=path go test -run TestValidateFile
func TestValidateFile(t *testing.T) {
	p := os.Getenv("CHARK_VALIDATE_SARIF")
	if p == "" {
		t.Skip("CHARK_VALIDATE_SARIF not set")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "testdata", schema, b)
}

func TestUnknownOption(t *testing.T) {
	if _, err := Factory(map[string]any{"nope": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
