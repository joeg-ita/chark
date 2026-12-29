package policy

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/model"
)

var now = time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)

func evaluate(t *testing.T, s *model.Scan, rego string) []string {
	t.Helper()
	vs, err := Evaluate(context.Background(), s, []Policy{{Name: "p", Rego: rego}}, now)
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(vs, Compare)
	out := []string{}
	for _, v := range vs {
		out = append(out, v.Level+": "+v.Message)
	}
	return out
}

// The policy that the documentation shows.
func TestExample(t *testing.T) {
	b, err := os.ReadFile("../../examples/policies/release.rego")
	if err != nil {
		t.Fatal(err)
	}
	s := testutil.AddVulnerabilities(testutil.AddCrypto(testutil.SampleScan()))
	s.PQC = pqc.Assess(s, pqc.Builtin())
	got := evaluate(t, s, string(b))
	for _, want := range []string{"deny: CVE-2021-44228 in log4j-core 2.14.1 is critical", "deny: CVE-2021-44228 in log4j-core is known to be exploited", "deny: no vulnerability data for npm", "deny: the certificate example.org has expired"} {
		if !slices.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	s.Vulnerabilities[0].Affects[0].Assessment = &model.Assessment{Status: "not_affected"}
	if got := evaluate(t, s, string(b)); slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, "log4j") }) {
		t.Errorf("not affected, but %q", got)
	}
	if got := evaluate(t, testutil.SampleScan(), string(b)); !slices.Equal(got, []string{"deny: the vulnerabilities were not looked for"}) {
		t.Errorf("nothing looked for: %q", got)
	}
}

func TestMessages(t *testing.T) {
	s := testutil.SampleScan()
	got := evaluate(t, s, `package chark
		warn contains "w" if true
		deny contains {"msg": "object"} if true
		deny contains "never" if false`)
	if !slices.Equal(got, []string{"deny: object", "warn: w"}) {
		t.Errorf("%q", got)
	}
	got = evaluate(t, s, `package chark
		deny contains sprintf("%d", [i]) if some i in numbers.range(1, 1500)
		warn contains concat("", [c | some i in numbers.range(1, 2000); c := "x"]) if true`)
	if len(got) != maxMessages+2 || !slices.Contains(got, "deny: … and 500 more") || !strings.HasSuffix(got[len(got)-1], "x…") {
		t.Errorf("%d messages, %q", len(got), got[len(got)-2:])
	}
	vs, err := Evaluate(context.Background(), s, []Policy{{Name: "p", Rego: "package chark\ndeny contains sprintf(\"%d\", [i]) if some i in numbers.range(1, 1001)", Global: true}}, now)
	if last := vs[len(vs)-1]; err != nil || !last.Rest || !last.Global || vs[0].Rest {
		t.Errorf("what is not listed: %+v, %v", last, err)
	}
}

func TestInvalid(t *testing.T) {
	for name, c := range map[string]struct{ rego, want string }{
		"syntax":       {`package chark deny {`, "invalid policy"},
		"empty":        {`# nothing`, "invalid policy"},
		"package":      {"package other\ndeny contains \"x\" if true", "must be chark, not other"},
		"no rules":     {"package chark\nallow if true", "would accept anything"},
		"unknown name": {"package chark\ndeny contains x if true", "unsafe"},
		"network":      {"package chark\ndeny contains \"x\" if http.send({\"method\": \"get\", \"url\": \"http://127.0.0.1\"})", "http.send"},
		"names":        {"package chark\ndeny contains \"x\" if net.lookup_ip_addr(\"example.org\")", "net.lookup_ip_addr"},
		"environment":  {"package chark\ndeny contains \"x\" if opa.runtime().env.HOME", "opa.runtime"},
	} {
		if err := Check(Policy{Name: "p", Rego: c.rego}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if _, err := Evaluate(context.Background(), testutil.SampleScan(), []Policy{{Name: "p", Rego: c.rego}}, now); err == nil {
			t.Errorf("%s: evaluated", name)
		}
	}
	// Only the evaluation can tell: none of these may look like an approval.
	for name, c := range map[string]struct{ rego, want string }{
		"not a set":       {"package chark\ndeny if true", "must be a set of messages"},
		"not a text":      {"package chark\ndeny contains 1 if true", "must be a text"},
		"empty message":   {"package chark\ndeny contains \"\" if true", "must be a text"},
		"failing builtin": {"package chark\ndeny contains \"x\" if time.parse_rfc3339_ns(\"yesterday\") > 0", "invalid policy"},
	} {
		if err := Check(Policy{Name: "p", Rego: c.rego}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if vs, err := Evaluate(context.Background(), testutil.SampleScan(), []Policy{{Name: "p", Rego: c.rego}}, now); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, %v; want %q", name, vs, err, c.want)
		}
	}
}

func TestLimits(t *testing.T) {
	endless := []Policy{{Name: "p", Rego: "package chark\ndeny contains \"x\" if { some i in numbers.range(1, 100000); some j in numbers.range(1, 100000); i * j == -1 }"}}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Evaluate(ctx, testutil.SampleScan(), endless, now); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Errorf("%v after %s", err, time.Since(start))
	}
	for range cap(slots) {
		slots <- struct{}{}
	}
	defer func() {
		for range cap(slots) {
			<-slots
		}
	}()
	if _, err := Evaluate(ctx, testutil.SampleScan(), []Policy{{Name: "p", Rego: "package chark\ndeny contains \"x\" if true"}}, now); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("without a free slot: %v", err)
	}
}
