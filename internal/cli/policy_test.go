package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/api"
)

func TestPolicy(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	t.Setenv("CHARK_PROJECT", "web")
	write(t, "requirements.txt", "django==4.2.7\n")
	deny := write(t, "deny.rego", "package chark\ndeny contains msg if { some c in input.components; c.name == \"django\"; msg := \"no django\" }\n")
	warn := write(t, "warn.rego", "package chark\nwarn contains \"look at it\" if true\n")

	if code, out, errs := run(t, "scan", "requirements.txt", "--policy"); code != ExitError || !strings.Contains(errs, "has no policies") || !strings.Contains(out, "django") {
		t.Errorf("without policies: %d %q %q", code, out, errs)
	}
	ok(t, "", "policy", "set", "mine", warn)
	if code, out, errs := run(t, "scan", "requirements.txt", "--policy"); code != ExitOK || !strings.Contains(errs, "warn  mine: look at it\naccepted by: mine") || strings.Contains(out, "accepted") {
		t.Errorf("a warning: %d %q %q", code, out, errs)
	}
	ok(t, "", "policy", "set", "strict", deny)
	if code, _, errs := run(t, "scan", "requirements.txt", "--policy"); code != ExitPolicy || !strings.Contains(errs, "deny  strict: no django") || !strings.Contains(errs, "1 violations") {
		t.Errorf("a denial: %d %q", code, errs)
	}
	// The violation counts more than the vulnerabilities that could not be checked.
	if code, _, errs := run(t, "scan", "requirements.txt", "--policy", "--fail-on", "low"); code != ExitPolicy || !strings.Contains(errs, "no vulnerability data") {
		t.Errorf("both: %d %q", code, errs)
	}
	var scans []api.Scan
	if err := json.Unmarshal([]byte(ok(t, "", "--json", "scans", "list", "-n", "1")), &scans); err != nil || len(scans) != 1 {
		t.Fatal(err)
	}
	id := scans[0].ID
	if code, _, _ := run(t, "report", id, "--policy"); code != ExitPolicy {
		t.Errorf("report: %d", code)
	}
	if code, out, _ := run(t, "policy", "check", id); code != ExitPolicy || !strings.Contains(out, "no django") {
		t.Errorf("check: %d %q", code, out)
	}
	if out := ok(t, "", "policy", "check", id, "--file", warn); !strings.Contains(out, "accepted by: test") {
		t.Errorf("try: %q", out)
	}
	var r api.PolicyResult
	if code, out, _ := run(t, "--json", "policy", "check", id); code != ExitPolicy || json.Unmarshal([]byte(out), &r) != nil || r.Passed || len(r.Policies) != 2 {
		t.Errorf("JSON: %d %q", code, out)
	}
	if out := ok(t, "", "policy", "list"); !strings.Contains(out, "strict") {
		t.Errorf("list: %q", out)
	}
	if out := ok(t, "", "policy", "show", "mine"); !strings.HasPrefix(out, "package chark\n") {
		t.Errorf("show: %q", out)
	}
	ok(t, "", "policy", "remove", "strict")
	if code, _, errs := run(t, "report", id, "--policy", "--fail-on", "low"); code != ExitError || !strings.Contains(errs, "no vulnerability data") {
		t.Errorf("only not checked: %d %q", code, errs)
	}
	refused(t, "has no policy", "policy", "show", "strict")
	refused(t, "no such file", "policy", "set", "x", "missing.rego")
	refused(t, "no such file", "policy", "check", id, "--file", "missing.rego")
	refused(t, "invalid policy", "policy", "set", "x", write(t, "bad.rego", "package other"))
	refused(t, "--no-wait", "scan", "requirements.txt", "--no-wait", "--policy")
}

func TestGlobalPoliciesAndExceptions(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	write(t, "requirements.txt", "django==4.2.7\n")
	deny := write(t, "deny.rego", "package chark\ndeny contains msg if { some c in input.components; c.name == \"django\"; msg := \"no django\" }\n")
	ok(t, "", "policy", "set", "--global", "company", deny)
	if out := ok(t, "", "policy", "list", "--global"); !strings.Contains(out, "company  server") {
		t.Errorf("list: %q", out)
	}
	t.Setenv("CHARK_PROJECT", "web")
	if out := ok(t, "", "policy", "list"); !strings.Contains(out, "company  server") {
		t.Errorf("list of the project: %q", out)
	}
	if out := ok(t, "", "policy", "show", "--global", "company"); !strings.HasPrefix(out, "package chark") {
		t.Errorf("show: %q", out)
	}
	refused(t, "the project has no policy", "policy", "show", "company")
	if code, _, errs := run(t, "scan", "requirements.txt", "--policy", "-t", "app"); code != ExitPolicy || !strings.Contains(errs, "deny  company (server): no django") {
		t.Errorf("without policies of the project: %d %q", code, errs)
	}
	var scans []api.Scan
	if err := json.Unmarshal([]byte(ok(t, "", "--json", "scans", "list")), &scans); err != nil {
		t.Fatal(err)
	}
	add := func(args ...string) []string {
		return append([]string{"exception", "add", "company", "no django", "--reason", "migration in January"}, args...)
	}
	refused(t, "--days", add("--days", "400")...)
	refused(t, "no such policy", add("--days", "30")...) // it is not of the project
	out := ok(t, "", add("--days", "30", "--global", "-t", "app")...)
	id := strings.Fields(out)[1]
	if out := ok(t, "", "policy", "check", scans[0].ID); !strings.Contains(out, "accepted  company (server): no django (until ") || !strings.Contains(out, "by root: migration in January)") {
		t.Errorf("check: %q", out)
	}
	if out := ok(t, "", "exception", "list"); !strings.Contains(out, id) || !strings.Contains(out, "server  app") {
		t.Errorf("list: %q", out)
	}
	ok(t, "", "exception", "remove", id)
	if out := ok(t, "", append([]string{"--json"}, add("--days", "1", "--global")...)...); !strings.Contains(out, `"expiresAt"`) {
		t.Errorf("JSON: %q", out)
	}
	ok(t, "", "policy", "remove", "--global", "company") // with its exceptions
	if out := ok(t, "", "--json", "exception", "list"); strings.TrimSpace(out) != "[]" {
		t.Errorf("left: %q", out)
	}
}
