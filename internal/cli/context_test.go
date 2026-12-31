package cli

import (
	"strings"
	"testing"
	"time"
)

func TestContext(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	write(t, "app/internal/cache/key.py", "import hashlib\nhashlib.md5(b'x')\n")
	write(t, "app/billing/keys.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	id, _, _ := strings.Cut(ok(t, "", "-p", "web", "scan", "app", "--no-wait"), "\n")
	for i := 0; i < 500 && !strings.Contains(ok(t, "", "-p", "web", "scans", "show", id), "succeeded"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	const doc = `# comments are for the file
statements:
  - asset: MD5
    paths: [internal/cache/**]
    purpose: identifier
    reason: names of the files in the cache
    expires: 2099-12-31
  - asset: RSA
    paths: [billing/**]
    lifetime: 15y
    exposure: internet
    reason: invoices are kept for ten years, and five more in court
    expires: 2099-12-31
`
	out := ok(t, "", "-p", "web", "context", "set", "main", write(t, "context.yml", doc))
	if !strings.Contains(out, "2 statements") {
		t.Error(out)
	}
	out = ok(t, "", "-p", "web", "report", id, "-f", "pqc")
	for _, want := range []string{"DECLARED TO PROTECT NOTHING", "late: what it protects today", "exposed: internet", "names of the files in the cache", "applied to 1 use "} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if out := ok(t, "", "-p", "web", "context", "list"); !strings.Contains(out, "main") || !strings.Contains(out, "root") {
		t.Error(out)
	}
	// What is written can be sent back.
	shown := ok(t, "", "-p", "web", "context", "show", "main")
	ok(t, shown, "-p", "web", "context", "set", "copy", "-")
	if again := ok(t, "", "-p", "web", "context", "show", "copy"); again != shown || !strings.Contains(shown, "lifetime: 15y") {
		t.Errorf("%s\n%s", shown, again)
	}
	if out := ok(t, "", "--json", "-p", "web", "context", "show", "main"); !strings.Contains(out, `"purpose": "identifier"`) {
		t.Error(out)
	}
	if code, _, errs := run(t, "-p", "web", "context", "set", "old", write(t, "old.yml", strings.ReplaceAll(doc, "2099", "2020"))); code != ExitOK || !strings.Contains(errs, "2 statements have expired") {
		t.Errorf("%d %s", code, errs)
	}
	refused(t, "field why not found", "-p", "web", "context", "set", "bad", write(t, "bad.yml", strings.Replace(doc, "reason", "why", 1)))
	refused(t, "reason is required", "-p", "web", "context", "set", "bad", write(t, "bad.yml", strings.Replace(doc, "names of the files in the cache", "", 1)))
	refused(t, "no such file", "-p", "web", "context", "set", "bad", "missing.yml")
	for _, n := range []string{"old", "copy", "main"} {
		ok(t, "", "-p", "web", "context", "remove", n)
	}
	if out := ok(t, "", "-p", "web", "report", id, "-f", "pqc"); strings.Contains(out, "DECLARED") {
		t.Errorf("removed, but\n%s", out)
	}
}
