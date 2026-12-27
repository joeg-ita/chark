package table

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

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
	if r.Name() != Name || !plugin.IsOffline(p) || r.Formats()[0] != Format {
		t.Errorf("name %q, formats %v", r.Name(), r.Formats())
	}
	var buf bytes.Buffer
	if err := r.Write(context.Background(), s, Format, &buf); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestWrite(t *testing.T) {
	s := testutil.SampleScan()
	s.Component("c-lib").Locations = append(s.Component("c-lib").Locations, "other.jar", "third.jar")
	out := write(t, s)
	for _, want := range []string{"org.apache.logging.log4j:log4j-core", "2.14.1", "(+2)", "3 components in app.ear"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "mystery" && (f[1] != "-" || f[3] != "-") {
			t.Errorf("missing values not shown as -: %q", l)
		}
	}
	if strings.Contains(out, "warnings") {
		t.Errorf("warnings shown without any:\n%s", out)
	}
}

func TestWarningsAreLimited(t *testing.T) {
	s := testutil.SampleScan()
	for i := range 12 {
		s.Warn("java", fmt.Sprintf("f%d", i), "broken\nstack trace")
	}
	out := write(t, s)
	if !strings.Contains(out, "12 warnings:") || !strings.Contains(out, "2 more") {
		t.Errorf("output:\n%s", out)
	}
	if strings.Contains(out, "f10") || strings.Contains(out, "stack trace") {
		t.Errorf("warnings not shortened:\n%s", out)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteErrorAndUnknownOption(t *testing.T) {
	if err := (reporter{}).Write(context.Background(), testutil.SampleScan(), Format, brokenWriter{}); err == nil {
		t.Error("write error ignored")
	}
	if _, err := Factory(map[string]any{"nope": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}

func TestVulnerabilities(t *testing.T) {
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	s.Vulnerabilities[1].Affects = append(s.Vulnerabilities[1].Affects, model.Affected{Component: "gone"})
	out := write(t, s)
	for _, want := range []string{"CVE-2021-44228", "94.5%", "2.15.0", "mystery (dev)", "2 vulnerabilities: 1 critical, 1 unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	s.Vulnerabilities = nil
	if out := write(t, s); !strings.Contains(out, "no known vulnerabilities (without data for: npm)") {
		t.Errorf("no vulnerabilities:\n%s", out)
	}
	if out := write(t, testutil.SampleScan()); strings.Contains(out, "vulnerabilities") {
		t.Errorf("not looked for:\n%s", out)
	}
}
