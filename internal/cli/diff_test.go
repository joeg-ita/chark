package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/api"
)

func TestFailOnDiff(t *testing.T) {
	d := api.ScanDiff{
		Vulnerabilities: []api.VulnerabilityChange{{Change: "new", Severity: "high"}, {Change: "new", Severity: "unknown"}, {Change: "new", Severity: "critical", Development: true},
			{Change: "resolved", Severity: "critical", Exploited: true}, {Change: "exploited", Severity: "critical", Exploited: true}},
		Cryptography: []api.CryptoChange{{Change: "added"}, {Change: "added", Regression: true}},
	}
	for _, c := range []struct {
		threshold string
		diff      api.ScanDiff
		code      int
		message   string
	}{
		{"", api.ScanDiff{Unchecked: []string{"npm"}}, ExitOK, ""},
		{"critical", d, ExitOK, ""},
		{"high", d, ExitPolicy, ": 1 new"},
		{"unknown", d, ExitPolicy, ": 2 new"},
		{"kev", d, ExitPolicy, ": 1 vulnerabilities newly known"},
		{"crypto", d, ExitPolicy, ": 1 new uses"},
		{"crypto", api.ScanDiff{Unchecked: []string{"npm"}}, ExitOK, ""},
		{"crypto", api.ScanDiff{Unchecked: []string{"cryptography"}}, ExitError, "not compared: cryptography"},
		{"low", api.ScanDiff{Unchecked: []string{"cryptography", "kev"}}, ExitOK, ""},
		{"kev", api.ScanDiff{Unchecked: []string{"kev"}}, ExitError, "not compared: kev"},
		{"low", api.ScanDiff{Unchecked: []string{"vulnerabilities"}}, ExitError, "vulnerabilities"},
	} {
		err := failOnDiff(c.threshold, c.diff)
		code, msg := ExitOK, ""
		if err != nil {
			code, msg = ExitError, err.Error()
			if e, ok := err.(exitCode); ok {
				code = e.code
			}
		}
		if code != c.code || !strings.Contains(msg, c.message) {
			t.Errorf("%s: %d %q, want %d %q", c.threshold, code, msg, c.code, c.message)
		}
	}
}

func TestDiff(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	t.Setenv("CHARK_PROJECT", "web")
	scan := func() string {
		t.Helper()
		var doc struct{ ID string }
		ok(t, "", "scan", "app")
		if err := json.Unmarshal([]byte(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(ok(t, "", "--json", "scans", "list", "-n", "1")), "["), "]")), &doc); err != nil || doc.ID == "" {
			t.Fatalf("no scan: %v", err)
		}
		return doc.ID
	}
	write(t, "app/requirements.txt", "django==4.2.7\nflask==1.0\n")
	a := scan()
	write(t, "app/requirements.txt", "django==4.2.8\nflask==1.0\n")
	write(t, "app/sshd_config", "KexAlgorithms diffie-hellman-group14-sha1\n")
	b := scan()
	out := ok(t, "", "diff", a, b)
	for _, want := range []string{"changed  django", "4.2.7  4.2.8", "REGRESSION", "(the target)", "note: a scan had no vulnerability data for: kev, pypi"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "flask") {
		t.Errorf("unchanged component in:\n%s", out)
	}
	if out := ok(t, "", "diff", a, a); !strings.Contains(out, "components: no changes") {
		t.Errorf("same scan: %s", out)
	}
	var d api.ScanDiff
	if err := json.Unmarshal([]byte(ok(t, "", "--json", "diff", b, a)), &d); err != nil || d.From != b || len(d.Components) != 1 {
		t.Errorf("%+v, %v", d, err)
	}
	if code, _, errs := run(t, "diff", a, b, "--fail-on", "crypto"); code != ExitPolicy {
		t.Errorf("crypto: %d %s", code, errs)
	}
	if code, _, errs := run(t, "diff", a, b, "--fail-on", "low"); code != ExitError || !strings.Contains(errs, "not compared: pypi") {
		t.Errorf("low: %d %s", code, errs)
	}
	refused(t, "not found", "diff", a, "nope")
	refused(t, "required", "diff", a)
}
