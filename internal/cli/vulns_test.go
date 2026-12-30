package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/servercli"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/api"
)

func TestFailOn(t *testing.T) {
	none := &api.VulnSummary{}
	some := &api.VulnSummary{High: 1, Low: 2, Unknown: 1}
	for _, c := range []struct {
		threshold string
		sum       *api.VulnSummary
		code      int
		message   string
		allow     bool
	}{
		{"", nil, ExitOK, "", false},
		{"low", nil, ExitError, "did not look for vulnerabilities", false},
		{"low", none, ExitOK, "", false},
		{"critical", some, ExitOK, "unknown severity", false},
		{"high", some, ExitPolicy, "1 vulnerabilities with severity high or higher", false},
		{"medium", some, ExitPolicy, ": 1 ", false},
		{"low", some, ExitPolicy, ": 3 ", false},
		{"unknown", some, ExitPolicy, ": 4 vulnerabilities of any severity", false},
		{"kev", some, ExitOK, "", false},
		{"kev", &api.VulnSummary{Low: 1, Exploited: 1}, ExitPolicy, "known to be exploited", false},
		{"critical", &api.VulnSummary{Unchecked: []string{"kev", "npm"}}, ExitError, "data for npm:", false},
		{"critical", &api.VulnSummary{Unchecked: []string{"conan"}}, ExitError, "disable their plugin", false},
		{"critical", &api.VulnSummary{Unchecked: []string{"kev"}}, ExitOK, "", false},
		{"kev", &api.VulnSummary{Unchecked: []string{"kev"}}, ExitError, "kev", false},
		{"critical", &api.VulnSummary{Critical: 1, Unchecked: []string{"npm"}}, ExitPolicy, "", false}, // certain anyway
		{"critical", &api.VulnSummary{UncheckedComponents: 3, NoneChecked: true}, ExitError, "3 components were not checked", false},
		{"kev", &api.VulnSummary{NoneChecked: true}, ExitError, "no component to check", false},
		{"critical", &api.VulnSummary{Critical: 1, UncheckedComponents: 3}, ExitPolicy, "", false},
		{"critical", &api.VulnSummary{UncheckedComponents: 3}, ExitOK, "3 components were not checked", true},
		{"critical", &api.VulnSummary{Unchecked: []string{"npm"}}, ExitOK, "data for npm", true},
		{"critical", &api.VulnSummary{Critical: 1, NoneChecked: true}, ExitPolicy, "", true},
	} {
		var log bytes.Buffer
		err := (&CLI{logger: newLogger(&log, Global{})}).failOn(c.threshold, c.allow, api.Scan{ID: "1", Vulnerabilities: c.sum})
		code, msg := ExitOK, log.String()
		if err != nil {
			code, msg = ExitError, err.Error()
			if e, ok := err.(exitCode); ok {
				code = e.code
			}
		}
		if code != c.code || !strings.Contains(msg, c.message) || c.message == "" && code == ExitOK && msg != "" {
			t.Errorf("%s with %+v: %d %q, want %d %q", c.threshold, c.sum, code, msg, c.code, c.message)
		}
	}
}

func TestFailOnEndToEnd(t *testing.T) {
	server(t, vulntest.New(t).Config())
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	t.Setenv("CHARK_PROJECT", "web")
	write(t, "requirements.txt", "Django==3.2.0\n")

	code, out, errs := run(t, "scan", "requirements.txt", "--fail-on", "high")
	if code != ExitError || !strings.Contains(errs, "no vulnerability data for pypi") || !strings.Contains(out, "django") {
		t.Errorf("never updated: %d %q %q", code, out, errs)
	}
	files, err := os.ReadDir("srv")
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	if code := (&servercli.CLI{Stdout: io.Discard, Stderr: io.Discard}).Run(context.Background(), []string{"-c", "srv/s.yml", "vulndb", "update"}); code != 0 {
		t.Fatal("update failed")
	}
	code, out, errs = run(t, "scan", "requirements.txt", "--fail-on", "critical", "-f", "table", "-f", "sarif=out.sarif")
	if code != ExitPolicy || !strings.Contains(out, "CVE-2021-35042") || !strings.Contains(errs, "--fail-on critical: 1") {
		t.Errorf("%d %q %q", code, out, errs)
	}
	if b, err := os.ReadFile("out.sarif"); err != nil || !strings.Contains(string(b), "CVE-2021-35042") {
		t.Errorf("SARIF: %v", err)
	}
	// What the server knew before the update, which it does not pretend to be nothing.
	if code, _, errs := run(t, "scan", "requirements.txt", "--as-of", "2026-01-01", "--fail-on", "critical"); code != ExitError || !strings.Contains(errs, "no vulnerability data for pypi") {
		t.Errorf("--as-of: %d %q", code, errs)
	}
	refused(t, "is not a date", "scan", "requirements.txt", "--as-of", "yesterday")
	id, _, _ := strings.Cut(ok(t, "", "scan", "requirements.txt", "--no-wait"), "\n")
	id = strings.TrimSpace(id)
	for {
		if show := ok(t, "", "scans", "show", id); strings.Contains(show, "vulnerabilities  1 critical, 0 high") {
			break
		} else if strings.Contains(show, "failed") {
			t.Fatal(show)
		}
	}
	out = ok(t, "", "simulate", id)
	for _, want := range []string{"django", "3.2.5", "resolved", "CVE-2021-35042", "vulnerabilities before: 1 critical", "vulnerabilities after:  0 critical", "note: what the new versions depend on"} {
		if !strings.Contains(out, want) {
			t.Errorf("simulate: no %q in:\n%s", want, out)
		}
	}
	if out := ok(t, "", "simulate", id, "django@3.2.4"); !strings.Contains(out, "vulnerabilities: no changes") || !strings.Contains(out, "after:  1 critical") {
		t.Errorf("simulate: %s", out)
	}
	if out := ok(t, "", "simulate", id, "--suggest", "pqc"); !strings.Contains(out, "none to suggest") {
		t.Errorf("simulate: %s", out)
	}
	if out := ok(t, "", "--json", "simulate", id, "Django@3.2.0=4.2.7"); !strings.Contains(out, `"major": true`) {
		t.Errorf("simulate: %s", out)
	}
	for _, bad := range []string{"django", "@4", "django@", "django@=1"} {
		refused(t, "must be component@", "simulate", id, bad)
	}
	refused(t, "already at 3.2.0", "simulate", id, "django@3.1")
	if code, _, errs := run(t, "report", id, "--fail-on", "low"); code != ExitPolicy {
		t.Errorf("report: %d %q", code, errs)
	}
	if code, _, errs := run(t, "report", id, "--fail-on", "kev"); code != ExitOK {
		t.Errorf("report on kev: %d %q", code, errs)
	}
	// What the project says it is not affected by does not count, from the next scan.
	doc := ok(t, "", "report", id, "-f", "openvex-json")
	if !strings.Contains(doc, "under_investigation") || !strings.Contains(doc, "pkg:pypi/django@3.2.0") {
		t.Errorf("OpenVEX: %s", doc)
	}
	doc = strings.ReplaceAll(doc, `"status": "under_investigation"`, `"status": "not_affected", "impact_statement": "the function is never used"`)
	refused(t, "not JSON", "vex", "set", "triage", write(t, "bad.json", "{"))
	refused(t, "no such file", "vex", "set", "triage", "missing.json")
	refused(t, "not an OpenVEX document", "vex", "set", "triage", write(t, "bad.json", `{"x":1}`))
	ok(t, "", "vex", "set", "triage", write(t, "vex.json", doc))
	if out := ok(t, "", "vex", "list"); !strings.Contains(out, "triage") {
		t.Errorf("list: %s", out)
	}
	if out := ok(t, "", "vex", "show", "triage"); !strings.Contains(out, "never used") {
		t.Errorf("show: %s", out)
	}
	if out := ok(t, "", "scan", "requirements.txt", "--fail-on", "low"); !strings.Contains(out, "not affected") || !strings.Contains(out, "0 vulnerabilities: 1 more that do not affect it") {
		t.Errorf("with VEX: %s", out)
	}
	if code, _, _ := run(t, "report", id, "--fail-on", "low"); code != ExitPolicy {
		t.Error("a past scan changed")
	}
	ok(t, "", "vex", "remove", "triage")
	ok(t, doc, "vex", "set", "triage", "-")
	ok(t, "", "vex", "remove", "triage")
	if code, _, errs := run(t, "scan", "requirements.txt", "--fail-on", "low"); code != ExitPolicy {
		t.Errorf("without VEX: %d %s", code, errs)
	}
	refused(t, "--no-wait", "scan", "requirements.txt", "--no-wait", "--fail-on", "low")
	refused(t, "nvalid", "scan", "requirements.txt", "--fail-on", "awful")
	refused(t, "only for --fail-on", "scan", "requirements.txt", "--allow-unchecked")
	refused(t, "only for --fail-on", "report", id, "--allow-unchecked")

	// Nothing to check is not a pass.
	write(t, "requirements.txt", "Django\n")
	if code, out, errs := run(t, "scan", "requirements.txt", "--fail-on", "low"); code != ExitError || !strings.Contains(errs, "1 components were not checked") || !strings.Contains(out, "vulnerabilities not checked") {
		t.Errorf("no version: %d %q %q", code, out, errs)
	}
	if code, _, errs := run(t, "scan", "requirements.txt", "--fail-on", "low", "--allow-unchecked"); code != ExitOK || !strings.Contains(errs, "1 components were not checked") {
		t.Errorf("--allow-unchecked: %d %q", code, errs)
	}
	write(t, "requirements.txt", "\n")
	if code, out, errs := run(t, "scan", "requirements.txt", "--fail-on", "low"); code != ExitError || !strings.Contains(errs, "no component to check") || !strings.Contains(out, "no component to compare") {
		t.Errorf("nothing: %d %q %q", code, out, errs)
	}
}
