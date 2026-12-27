package vulndb

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
)

func parse(t *testing.T, ecosystem, doc string) map[string]Advisory {
	t.Helper()
	recs, err := parseOSV(ecosystem, []byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Advisory{}
	for _, r := range recs {
		var a Advisory
		if err := json.Unmarshal(r.Data, &a); err != nil {
			t.Fatal(err)
		}
		out[r.Key] = a
	}
	return out
}

func TestParseOSV(t *testing.T) {
	got := parse(t, "pypi", `{"id":"X-1","aliases":["CVE-1"],"summary":"a\n b\u0000","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},{"type":"Ubuntu","score":"high"}],
		"affected":[
			{"package":{"ecosystem":"PyPI","name":"Zope.Interface"},"versions":["1.0","1.5","0.1-odd"],
			 "ranges":[{"type":"GIT","events":[{"introduced":"0"}]},{"type":"ECOSYSTEM","events":[{"fixed":"2.0"},{"introduced":"1.0"}]}]},
			{"package":{"ecosystem":"PyPI","name":"zope_interface"},"severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"}],"versions":["9"]},
			{"package":{"ecosystem":"npm","name":"other"},"versions":["1"]}],
		"database_specific":{"severity":["not a string"]}}`)
	a, ok := got["zope-interface"]
	if len(got) != 1 || !ok {
		t.Fatalf("packages: %v", got)
	}
	if a.Summary != "a b" || !slices.Equal(a.Versions, []string{"0.1-odd", "9"}) || len(a.Ranges) != 1 || a.Ranges[0][0].Introduced != "1.0" {
		t.Errorf("%+v", a)
	}
	if len(a.CVSS) != 2 || a.CVSS[0].Score != 9.8 || a.Severity != "" || a.severity() != model.SeverityMedium {
		t.Errorf("CVSS %+v, severity %q: the newest version counts", a.CVSS, a.severity())
	}

	if got := parse(t, "npm", `{"id":"W","withdrawn":"2024-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"x"}}]}`); len(got) != 0 {
		t.Errorf("withdrawn: %v", got)
	}
	if got := parse(t, "npm", `{"id":"MAL-1","affected":[{"package":{"ecosystem":"npm","name":"x"},"versions":["1.0.0"]}]}`); got["x"].Severity != model.SeverityCritical {
		t.Errorf("malicious package: %v", got)
	}
	for kind, want := range map[string]int{`"unmaintained"`: 0, `"notice"`: 0, `"unsound"`: 1, `null`: 1, `{"x":1}`: 1} {
		if got := parse(t, "cargo", `{"id":"RUSTSEC-1","affected":[{"package":{"ecosystem":"crates.io","name":"x"},"versions":["1.0.0"],"database_specific":{"informational":`+kind+`}}]}`); len(got) != want {
			t.Errorf("informational %s: %v", kind, got)
		}
	}
	for _, doc := range []string{"nope", "{}"} {
		if _, err := parseOSV("npm", []byte(doc)); err == nil {
			t.Errorf("%q accepted", doc)
		}
	}
	if s := short(strings.Repeat("à", 400)); len([]rune(s)) != 301 {
		t.Errorf("summary of %d characters", len([]rune(s)))
	}
}

func TestSeverity(t *testing.T) {
	for vector, want := range map[string]struct{ version, severity string }{
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":                    {"3.0", model.SeverityCritical},
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N":                    {"3.1", model.SeverityHigh},
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N":                    {"3.1", model.SeverityUnknown},
		"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N":                    {"3.1", model.SeverityLow},
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": {"4.0", model.SeverityCritical},
		"AV:N/AC:L/Au:N/C:P/I:N/A:N":                                      {"2.0", model.SeverityMedium},
	} {
		c, err := parseCVSS(vector)
		if err != nil || c.Version != want.version || c.Severity() != want.severity {
			t.Errorf("%s: %+v %s, %v", vector, c, c.Severity(), err)
		}
	}
	for _, v := range []string{"", "CVSS:3.0/x", "CVSS:3.1/x", "CVSS:4.0/x", "CVSS:5.0/AV:N"} {
		if _, err := parseCVSS(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
	for in, want := range map[string]string{"MODERATE": "medium", "Critical": "critical", "": "", "awful": ""} {
		if got := label(in); got != want {
			t.Errorf("label %q: %q", in, got)
		}
	}
}

func TestAffects(t *testing.T) {
	a := Advisory{Versions: []string{"9.0.0", "odd"}, Ranges: [][]Event{
		sorted("maven", []Event{{Introduced: "2.0-beta9"}, {Fixed: "2.3.1"}}),
		sorted("maven", []Event{{Fixed: "2.15.0"}, {Introduced: "2.13.0"}, {}}),
		sorted("maven", []Event{{Introduced: "3"}, {LastAffected: "3.5"}, {Introduced: "4"}, {Fixed: "4.1"}, {Introduced: "5"}}),
	}}
	for v, fixed := range map[string]string{"2.0-beta9": "2.3.1", "2.3": "2.3.1", "2.14.1": "2.15.0", "3.5": "", "4.0.9": "4.1", "7": "", "9": "", "odd": ""} {
		hit, f, err := a.affects("maven", v)
		if !hit || err != nil || strings.Join(f, ",") != fixed {
			t.Errorf("%s: %v %v %v, want fixed in %q", v, hit, f, err, fixed)
		}
	}
	for _, v := range []string{"1", "2.0-beta8", "2.3.1", "2.12", "2.15.0", "2.15.0.Final", "3.5.1", "4.1", "4.9"} {
		if hit, _, err := a.affects("maven", v); hit || err != nil {
			t.Errorf("%s is affected, %v", v, err)
		}
	}
	all := Advisory{Ranges: [][]Event{sorted("golang", []Event{{Fixed: "1.2.3"}, {Introduced: "0"}})}, Versions: []string{"weird"}}
	if hit, _, err := all.affects("golang", "v0.0.0-20200101000000-abcdefabcdef"); !hit || err != nil {
		t.Errorf("before every version: %v %v", hit, err)
	}
	if hit, _, err := all.affects("golang", "devel"); hit || err == nil {
		t.Errorf("not a version: %v %v", hit, err)
	}
	if hit, _, _ := all.affects("golang", "weird"); !hit {
		t.Error("a listed version must not need a comparison")
	}
}

func TestPackageNames(t *testing.T) {
	for _, c := range [][3]string{{"pypi", "Foo._-Bar", "foo-bar"}, {"maven", "Org:X_y", "Org:X_y"}, {"golang", "github.com/Masterminds/goutils", "github.com/masterminds/goutils"}} {
		if got := packageName(c[0], c[1]); got != c[2] {
			t.Errorf("%v: %q", c, got)
		}
	}
}
