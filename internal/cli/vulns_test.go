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
	}{
		{"", nil, ExitOK, ""},
		{"low", nil, ExitError, "did not look for vulnerabilities"},
		{"low", none, ExitOK, ""},
		{"critical", some, ExitOK, "unknown severity"},
		{"high", some, ExitPolicy, "1 vulnerabilities with severity high or higher"},
		{"medium", some, ExitPolicy, ": 1 "},
		{"low", some, ExitPolicy, ": 3 "},
		{"unknown", some, ExitPolicy, ": 4 vulnerabilities of any severity"},
		{"kev", some, ExitOK, ""},
		{"kev", &api.VulnSummary{Low: 1, Exploited: 1}, ExitPolicy, "known to be exploited"},
		{"critical", &api.VulnSummary{Unchecked: []string{"kev", "npm"}}, ExitError, "data for npm:"},
		{"critical", &api.VulnSummary{Unchecked: []string{"kev"}}, ExitOK, ""},
		{"kev", &api.VulnSummary{Unchecked: []string{"kev"}}, ExitError, "kev"},
		{"critical", &api.VulnSummary{Critical: 1, Unchecked: []string{"npm"}}, ExitPolicy, ""}, // certain anyway
	} {
		var log bytes.Buffer
		err := (&CLI{logger: newLogger(&log, Global{})}).failOn(c.threshold, api.Scan{ID: "1", Vulnerabilities: c.sum})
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
	id, _, _ := strings.Cut(ok(t, "", "scan", "requirements.txt", "--no-wait"), "\n")
	id = strings.TrimSpace(id)
	for {
		if show := ok(t, "", "scans", "show", id); strings.Contains(show, "vulnerabilities  1 critical, 0 high") {
			break
		} else if strings.Contains(show, "failed") {
			t.Fatal(show)
		}
	}
	if code, _, errs := run(t, "report", id, "--fail-on", "low"); code != ExitPolicy {
		t.Errorf("report: %d %q", code, errs)
	}
	if code, _, errs := run(t, "report", id, "--fail-on", "kev"); code != ExitOK {
		t.Errorf("report on kev: %d %q", code, errs)
	}
	refused(t, "--no-wait", "scan", "requirements.txt", "--no-wait", "--fail-on", "low")
	refused(t, "nvalid", "scan", "requirements.txt", "--fail-on", "awful")
}
