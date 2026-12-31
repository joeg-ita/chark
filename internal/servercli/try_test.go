package servercli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
)

func TestTry(t *testing.T) {
	t.Chdir(t.TempDir())
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("CHARK_SERVER_CONFIG", "/etc/chark/not-mounted.yml") // as in the image
	t.Setenv(config.DatabaseURLEnv, "")
	write := func(name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("app/requirements.txt", "Django==3.2.0\n")
	write("app/key.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	write("app/skipped/key.py", "import hashlib\nhashlib.md5(b'x')\n")
	// It would stop the command, if it was read.
	write("chark-server.yml", "this belongs to what is scanned: true\n")

	code, out, errs := run(t, "", "try", "app", "--exclude", "skipped", "--name", "shop", "-f", "table", "-o", "out", "-f", "pqc=plan.txt,html=report.html", "--profile", "nist-ir8547,cnsa2")
	if code != 0 || !strings.Contains(out, "RSA-2048") || strings.Contains(out, "MD5") || !strings.Contains(out, "components in shop") || !strings.Contains(errs, "the vulnerabilities were not looked for") {
		t.Errorf("%d\n%s\n%s", code, out, errs)
	}
	for file, want := range map[string]string{"out/plan.txt": "cnsa2", "out/report.html": "They were not looked for."} {
		if b, err := os.ReadFile(file); err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s: %v\n%s", file, err, b)
		}
	}

	// A single file, with the vulnerabilities.
	srv := vulntest.New(t)
	write("conf.yml", srv.Config()+"scan: {isolate: false}\n")
	code, out, errs = run(t, "", "-c", "conf.yml", "try", "app/requirements.txt", "--vulns")
	if code != 0 || !strings.Contains(out, "CVE-2021-35042") || strings.Contains(errs, "not looked for") {
		t.Errorf("%d\n%s\n%s", code, out, errs)
	}

	for want, args := range map[string][]string{
		"no such file":                   {"nothing"},
		"unknown format":                 {"app", "-f", "pdf"},
		"only one format":                {"app", "-f", "table,pqc"},
		"only for git repositories":      {"app", "--ref", "main"},
		"neither a file nor a directory": {"/dev/null"},
		"post-quantum profiles":          {"app", "--profile", "nope"},
		"reading configuration":          {"app", "-c", "missing.yml"},
		"format table: ":                 {"app", "-f", "table=app/key.py/x"},
		"the required argument":          {},
		"does not have a public address": {"https://127.0.0.1/repo.git"},
	} {
		if code, _, errs := run(t, "", append([]string{"try"}, args...)...); code != 2 || !strings.Contains(errs, want) {
			t.Errorf("%v: %d, no %q in %s", args, code, want, errs)
		}
	}
	if left, _ := os.ReadDir(tmp); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// The image has no /tmp.
func TestTryDirectory(t *testing.T) {
	data := t.TempDir()
	t.Setenv("TMPDIR", filepath.Join(data, "missing"))
	if d, err := tempDir(data); err != nil || filepath.Dir(d) != data {
		t.Errorf("%q, %v", d, err)
	}
	if _, err := tempDir(filepath.Join(data, "missing")); err == nil || !strings.Contains(err.Error(), "TMPDIR") {
		t.Errorf("err = %v", err)
	}
}
