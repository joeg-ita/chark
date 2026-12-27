package vex

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/model"
)

const schema = "https://github.com/openvex/spec/openvex_json_schema_0.2.0.json"

func sample() *model.Scan {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	s.Vulnerabilities[1].Affects[1].Linked = []string{"a.F"} // com.example:web
	return s
}

func TestGenerate(t *testing.T) {
	s := sample()
	s.Vulnerabilities[0].Affects[0].Assessment = &model.Assessment{Status: "not_affected", Justification: notPresent, Statement: "Not there.", Source: "go-reachability"}
	d, err := Generate(s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "testdata", schema, b)
	if _, err := Parse(b); err != nil {
		t.Errorf("chark does not read what it writes: %v", err)
	}
	if again, _ := Generate(s); again.ID != d.ID {
		t.Error("the same scan gives another document")
	}
	// The component without a purl cannot be named.
	if len(d.Statements) != 2 || d.Statements[0].ImpactStatement != "Not there." || d.Statements[0].Products[0].ID != "pkg:generic/app.ear" ||
		d.Statements[1].Status != "under_investigation" || !strings.Contains(d.Statements[1].StatusNotes, "a.F") || len(d.Statements[1].Products[0].Subcomponents) != 1 {
		t.Errorf("%s", b)
	}
	s.Vulnerabilities[0].Affects[0].Assessment = &model.Assessment{Status: "affected", Statement: "Upgrade.", Source: "vex:x"}
	s.Vulnerabilities[0].Affects = append(s.Vulnerabilities[0].Affects, s.Vulnerabilities[0].Affects[0], model.Affected{Component: "gone"})
	if d, err = Generate(s); err != nil || d.Statements[0].ActionStatement != "Upgrade." || len(d.Statements[0].Products[0].Subcomponents) != 1 {
		t.Errorf("%+v, %v", d, err)
	}
	if b, err = json.Marshal(d); err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "testdata", schema, b)
	if _, err := Generate(testutil.SampleScan()); !errors.Is(err, ErrNothing) {
		t.Errorf("without vulnerabilities: %v", err)
	}
}

func doc(statements string) []byte {
	return []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/1","author":"Ada","timestamp":"2026-12-01T00:00:00Z","version":1,"statements":[` + statements + `]}`)
}

func TestParse(t *testing.T) {
	const products = `"products":[{"@id":"pkg:maven/a/b@1"}]`
	for name, c := range map[string]struct{ in, want string }{
		"valid":            {`{"vulnerability":{"name":"CVE-1"},"status":"fixed",` + products + `}`, ""},
		"purl apart":       {`{"vulnerability":{"name":"CVE-1"},"status":"fixed","products":[{"identifiers":{"purl":"pkg:npm/x"}}]}`, ""},
		"no statements":    {``, "no statements"},
		"no name":          {`{"vulnerability":{},"status":"fixed",` + products + `}`, "name of the vulnerability"},
		"status":           {`{"vulnerability":{"name":"CVE-1"},"status":"fine",` + products + `}`, `unknown status "fine"`},
		"justification":    {`{"vulnerability":{"name":"CVE-1"},"status":"not_affected","justification":"trust me",` + products + `}`, "unknown justification"},
		"no justification": {`{"vulnerability":{"name":"CVE-1"},"status":"not_affected",` + products + `}`, "needs a justification"},
		"no action":        {`{"vulnerability":{"name":"CVE-1"},"status":"affected",` + products + `}`, "needs an action_statement"},
		"no products":      {`{"vulnerability":{"name":"CVE-1"},"status":"fixed"}`, "no products"},
		"not a purl":       {`{"vulnerability":{"name":"CVE-1"},"status":"fixed","products":[{"@id":"https://example.org/x"}]}`, "not a purl"},
		"part not a purl":  {`{"vulnerability":{"name":"CVE-1"},"status":"fixed","products":[{"@id":"pkg:npm/x","subcomponents":[{"@id":"y"}]}]}`, "not a purl"},
		"unknown field":    {`{"vulnerability":{"name":"CVE-1"},"state":"fixed"}`, "state"},
	} {
		if _, err := Parse(doc(c.in)); (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	valid := string(doc(`{"vulnerability":{"name":"CVE-1"},"status":"fixed",` + products + `}`))
	for old, replacement := range map[string]string{"openvex.dev": "example.org", `"author":"Ada",`: "", "{": "[", "]}": "]} {}"} {
		if _, err := Parse([]byte(strings.Replace(valid, old, replacement, 1))); err == nil {
			t.Errorf("accepted with %q as %q", old, replacement)
		}
	}
}

func TestApply(t *testing.T) {
	const (
		log4j = "pkg:maven/org.apache.logging.log4j/log4j-core"
		web   = "pkg:maven/com.example/web"
	)
	product := func(id string, parts ...string) []Product {
		p := Product{Component: Component{ID: id}}
		for _, x := range parts {
			p.Subcomponents = append(p.Subcomponents, Component{ID: x})
		}
		return []Product{p}
	}
	for name, c := range map[string]struct {
		vulnerability string
		products      []Product
		applies       bool
	}{
		"component":                    {"CVE-2021-44228", product(log4j + "@2.14.1"), true},
		"any version":                  {"CVE-2021-44228", product(log4j), true},
		"alias":                        {"GHSA-jfh8-c2jp-5v3q", product(log4j), true},
		"another version":              {"CVE-2021-44228", product(log4j + "@2.15.0"), false},
		"another vulnerability":        {"CVE-2021-1", product(log4j), false},
		"target":                       {"CVE-2021-44228", product("pkg:generic/app.ear"), true},
		"part of the target":           {"CVE-2021-44228", product("pkg:generic/app.ear", web, log4j), true},
		"another part":                 {"CVE-2021-44228", product("pkg:generic/app.ear", web), false},
		"part of something inside":     {"CVE-2021-44228", product(web, log4j), true},
		"another part of it":           {"CVE-2021-44228", product(web, web), false},
		"part of something not inside": {"CVE-2021-44228", product("pkg:maven/com.example/other", log4j), false},
		"product of something else":    {"CVE-2021-44228", product("pkg:generic/other.ear", log4j), false},
	} {
		s := sample()
		at := time.Now()
		Apply(s, []Named{{"triage", &Document{Timestamp: &at, Statements: []Statement{
			{Vulnerability: Vulnerability{Name: c.vulnerability}, Products: c.products, Status: "not_affected", ImpactStatement: "why"}}}}})
		a := s.Vulnerabilities[0].Affects[0]
		if a.Dismissed() != c.applies || c.applies && (a.Assessment.Source != "vex:triage" || a.Assessment.Statement != "why") {
			t.Errorf("%s: %+v", name, a.Assessment)
		}
		if s.Vulnerabilities[1].Affects[0].Assessment != nil {
			t.Errorf("%s: another vulnerability has it too", name)
		}
	}
	if (Component{ID: "x"}).is(log4j) {
		t.Error("not a purl")
	}
}

func TestPrecedence(t *testing.T) {
	day := func(n int) *time.Time { d := time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC); return &d }
	st := func(status, justification string, at *time.Time) Statement {
		return Statement{Vulnerability: Vulnerability{Name: "other", Aliases: []string{"OSV-2026-1"}}, Status: status, Justification: justification, Timestamp: at,
			Products: []Product{{Component: Component{ID: "pkg:generic/app.ear"}}}}
	}
	s := sample()
	s.Vulnerabilities = append(s.Vulnerabilities, &model.Vulnerability{ID: "X", Affects: []model.Affected{{Component: "gone"}}})
	s.Vulnerabilities[1].Affects[0].Assessment = &model.Assessment{Status: "not_affected", Source: "go-reachability"}
	Apply(s, []Named{{"b", &Document{Timestamp: day(1), Statements: []Statement{st("affected", "", day(9)), st("fixed", "", nil)}}},
		{"a", &Document{Timestamp: day(20), Statements: []Statement{st("under_investigation", "", day(8))}}}})
	for _, a := range s.Vulnerabilities[1].Affects { // the component without a purl is in the target too
		if a.Assessment.Status != "affected" || a.Assessment.Source != "vex:b" {
			t.Errorf("%+v", a.Assessment)
		}
	}
	// The scan found the code that the statement says is not there.
	before := len(s.Metadata.Warnings)
	Apply(s, []Named{{"c", &Document{Timestamp: day(21), Statements: []Statement{st("not_affected", notPresent, nil)}}}})
	got := s.Vulnerabilities[1].Affects
	if !got[0].Dismissed() || got[1].Dismissed() || len(s.Metadata.Warnings) != before+1 || !slices.ContainsFunc(s.Metadata.Warnings, func(w model.Warning) bool { return strings.Contains(w.Message, "it is there: a.F") }) {
		t.Errorf("%+v, %+v", got, s.Metadata.Warnings)
	}
}

// A document written from a result that was checked again has the date of that.
func TestGenerateAfterRecheck(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	at := s.Metadata.StartedAt.AddDate(0, 0, 3)
	s.Metadata.RecheckedAt = &at
	if d, err := Generate(s); err != nil || !d.Timestamp.Equal(at) {
		t.Errorf("%+v, %v", d, err)
	}
}
