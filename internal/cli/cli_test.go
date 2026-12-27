package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := &CLI{Stdout: &out, Stderr: &errb}
	code := c.Run(context.Background(), args)
	return code, out.String(), errb.String()
}

func project(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("django==4.2.7\nrequests==2.31.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHARK_CONFIG", "")
	t.Chdir(dir) // no chark.yml here
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	return dir
}

func TestScanTable(t *testing.T) {
	dir := project(t)
	code, out, errs := run(t, "scan", dir)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if !strings.Contains(out, "django") || !strings.Contains(out, "2 components") {
		t.Errorf("output:\n%s", out)
	}
}

func TestSBOMDefaultsToCycloneDX(t *testing.T) {
	dir := project(t)
	code, out, errs := run(t, "sbom", dir)
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var bom map[string]any
	if err := json.Unmarshal([]byte(out), &bom); err != nil || bom["bomFormat"] != "CycloneDX" {
		t.Errorf("not a CycloneDX BOM: %v\n%s", err, out)
	}
}

func TestFilesAndReportRoundTrip(t *testing.T) {
	dir := project(t)
	outDir := t.TempDir()
	code, _, errs := run(t, "scan", dir, "-o", outDir, "-f", "chark-json=scan.json,spdx-json=sbom.spdx.json", "-f", "cyclonedx-xml=bom.xml")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errs)
	}
	for _, f := range []string{"scan.json", "sbom.spdx.json", "bom.xml"} {
		if st, err := os.Stat(filepath.Join(outDir, f)); err != nil || st.Size() == 0 {
			t.Errorf("%s not written: %v", f, err)
		}
	}
	code, out, errs := run(t, "report", filepath.Join(outDir, "scan.json"), "-f", "cyclonedx-json")
	if code != ExitOK || !strings.Contains(out, "pkg:pypi/django@4.2.7") {
		t.Errorf("report exit %d: %s\n%s", code, errs, out)
	}
}

func TestErrors(t *testing.T) {
	dir := project(t)
	cases := []struct {
		args []string
		msg  string
	}{
		{[]string{"scan", dir, "-f", "nope"}, "unknown format"},
		{[]string{"scan", dir, "-f", "table", "-f", "spdx-json"}, "only one format"},
		{[]string{"scan", dir, "--disable", "nope"}, "unknown plugin"},
		{[]string{"scan", filepath.Join(dir, "missing")}, "no active source"},
		{[]string{"scan"}, "target"},
		{[]string{"-c", filepath.Join(dir, "missing.yml"), "scan", dir}, "missing.yml"},
	}
	for _, c := range cases {
		code, _, errs := run(t, c.args...)
		if code != ExitError || !strings.Contains(errs, c.msg) {
			t.Errorf("%v: exit %d, stderr %q; want %d with %q", c.args, code, errs, ExitError, c.msg)
		}
	}
}

func TestDisablePlugin(t *testing.T) {
	dir := project(t)
	code, out, _ := run(t, "scan", dir, "--disable", "python")
	if code != ExitOK || strings.Contains(out, "django") {
		t.Errorf("python still active: %s", out)
	}
}

func TestConfigInitAndValidate(t *testing.T) {
	dir := project(t)
	p := filepath.Join(dir, "chark.yml")
	if code, _, errs := run(t, "config", "init", p); code != ExitOK {
		t.Fatalf("init: %s", errs)
	}
	if code, _, errs := run(t, "config", "init", p); code != ExitError || !strings.Contains(errs, "already exists") {
		t.Errorf("second init: %d %s", code, errs)
	}
	code, out, errs := run(t, "-c", p, "config", "validate")
	if code != ExitOK || !strings.Contains(out, "configuration ok") {
		t.Errorf("validate: %d %s %s", code, out, errs)
	}
}

func TestHelpAndVersion(t *testing.T) {
	if code, out, _ := run(t, "--help"); code != ExitOK || !strings.Contains(out, "scan") {
		t.Errorf("help: %d %s", code, out)
	}
	if code, out, _ := run(t, "version"); code != ExitOK || !strings.HasPrefix(out, "chark ") {
		t.Errorf("version: %d %s", code, out)
	}
	if code, out, _ := run(t, "plugin", "list"); code != ExitOK || !strings.Contains(out, "cyclonedx-json") {
		t.Errorf("plugin list: %d %s", code, out)
	}
}
