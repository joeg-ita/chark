package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExitCodeError(t *testing.T) {
	cause := errors.New("policy violated")
	if got := (exitCode{ExitPolicy, cause}).Error(); got != "policy violated" {
		t.Errorf("with a cause: %q", got)
	}
	if got := (exitCode{ExitPolicy, nil}).Error(); got != "exit 1" {
		t.Errorf("without a cause: %q", got)
	}
}

func TestLogLevelsAndFormat(t *testing.T) {
	cases := []struct {
		g    Global
		want []string // messages expected in the log
	}{
		{Global{}, []string{"warn", "error"}},
		{Global{Quiet: true}, []string{"error"}},
		{Global{Verbose: []bool{true}}, []string{"info", "warn", "error"}},
		{Global{Verbose: []bool{true, true}}, []string{"debug", "info", "warn", "error"}},
		{Global{LogFormat: "json"}, []string{"warn", "error"}},
	}
	for _, c := range cases {
		var buf bytes.Buffer
		l := newLogger(&buf, c.g)
		l.Debug("m-debug")
		l.Info("m-info")
		l.Warn("m-warn")
		l.Error("m-error")
		out := buf.String()
		if n := strings.Count(out, "m-"); n != len(c.want) {
			t.Errorf("%+v: %d messages, want %v:\n%s", c.g, n, c.want, out)
		}
		for _, w := range c.want {
			if !strings.Contains(out, "m-"+w) {
				t.Errorf("%+v: no %s message", c.g, w)
			}
		}
		if json := strings.HasPrefix(out, "{"); json != (c.g.LogFormat == "json") {
			t.Errorf("%+v: wrong format:\n%s", c.g, out)
		}
	}
}

func TestVerboseScanLogsWarnings(t *testing.T) {
	dir := project(t)
	if err := os.WriteFile(filepath.Join(dir, "broken.tgz"), []byte("not gzip"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errs := run(t, "-v", "scan", dir, "--parallelism", "1", "--max-depth", "2", "--exclude", "nothing", "-f", "table="+filepath.Join(t.TempDir(), "out.txt"))
	if code != ExitOK || !strings.Contains(errs, "broken.tgz") || !strings.Contains(errs, "report written") {
		t.Errorf("exit %d, log:\n%s", code, errs)
	}
}

func TestWriteFileIsAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte("previous"), 0o644); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	err := writeFile(path, func(f *os.File) error {
		if _, err := io.WriteString(f, "half a rep"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "previous" {
		t.Errorf("the previous report was damaged: %q", b)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("temporary file left behind: %v", left)
	}
	// A regular file in place of the directory.
	if err := writeFile(filepath.Join(path, "x"), func(*os.File) error { return nil }); err == nil {
		t.Error("report written under a file")
	}
}

func TestReportErrors(t *testing.T) {
	dir := project(t)
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		msg  string
	}{
		{[]string{"report", bad}, "chark-json"},
		{[]string{"report", filepath.Join(dir, "missing.json")}, "missing.json"},
		{[]string{"report", bad, "-f", "nope"}, "unknown format"},
		{[]string{"report", bad, "-f", "=x"}, "empty format"},
		{[]string{"report", bad, "--enable", "nope"}, "unknown plugin"},
		{[]string{"plugin", "list", "--enable", "nope"}, "unknown plugin"},
		{[]string{"config", "validate", "--enable", "nope"}, "unknown plugin"},
	} {
		if code, _, errs := run(t, c.args...); code != ExitError || !strings.Contains(errs, c.msg) {
			t.Errorf("%v: exit %d, stderr %q; want %q", c.args, code, errs, c.msg)
		}
	}
}

func TestConfigDefaultsAndForce(t *testing.T) {
	project(t)
	if code, out, _ := run(t, "config", "validate"); code != ExitOK || !strings.Contains(out, "defaults") {
		t.Errorf("validate without a file: %d %s", code, out)
	}
	for _, args := range [][]string{{"config", "init"}, {"config", "init", "--force"}} {
		if code, out, errs := run(t, args...); code != ExitOK || !strings.Contains(out, "chark.yml") {
			t.Errorf("%v: %d %s %s", args, code, out, errs)
		}
	}
	if code, _, _ := run(t, "config", "init", "missing-dir/chark.yml"); code != ExitError {
		t.Errorf("init in a missing directory: exit %d", code)
	}
}

func TestUnknownOption(t *testing.T) {
	if code, _, errs := run(t, "--no-such-option"); code != ExitError || errs == "" {
		t.Errorf("exit %d, %q", code, errs)
	}
}
