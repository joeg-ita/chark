package cli

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/pkg/api"
)

func TestSearchCommands(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	if err := os.Mkdir("app", 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, "app/requirements.txt", "django==4.2.7\ncryptography==41.0.0\n")
	write(t, "app/key.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	for _, p := range []string{"web", "api"} {
		ok(t, "", "project", "create", p)
		ok(t, "", "-p", p, "scan", "app")
	}
	search := func(args ...string) (l api.ComponentMatchList) {
		t.Helper()
		if err := json.Unmarshal([]byte(ok(t, "", append([]string{"--json", "search", "component"}, args...)...)), &l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	for deadline := time.Now().Add(10 * time.Second); search("django").Coverage.NotIndexed > 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not indexed")
		}
	}
	if l := search("Dj*", "--version", ">=4, <5"); len(l.Items) != 2 || l.Items[0].Project != "api" {
		t.Errorf("%+v", l)
	}
	if l := search("django", "--version", "3.*"); len(l.Items) != 0 || l.Coverage.Targets != 2 {
		t.Errorf("%+v", l)
	}
	if code, out, errs := run(t, "search", "component", "django", "-n", "1"); code != ExitOK || !strings.Contains(out, "4.2.7") || !strings.Contains(errs, "only the first 1") {
		t.Errorf("%d %s %s", code, out, errs)
	}
	// Without data nobody can say that they are safe.
	if code, _, errs := run(t, "search", "vulnerability", "CVE-2021-44228"); code != ExitOK || !strings.Contains(errs, "2 targets have components without vulnerability data") || !strings.Contains(errs, "nothing found in the last results of 2") {
		t.Errorf("%d %s", code, errs)
	}
	if out := ok(t, "", "search", "crypto", "RSA*"); strings.Count(out, "RSA-2048") != 2 || !strings.Contains(out, "cryptography 41.0.0") || !strings.Contains(out, "vulnerable") {
		t.Errorf("%s", out)
	}
	if out := ok(t, "", "search", "crypto", "--library", "cryptography", "--type", "algorithm", "--quantum", "vulnerable", "-n", "1"); strings.Count(out, "RSA-2048") != 1 {
		t.Errorf("%s", out)
	}
	if code, _, errs := run(t, "search", "crypto", "--type", "key"); code != ExitOK || !strings.Contains(errs, "nothing found in the last results of 2") {
		t.Errorf("%d %s", code, errs)
	}
	refused(t, "name, type, quantum, fingerprint or library is required", "search", "crypto")
	refused(t, "SHA-256", "search", "crypto", "--fingerprint", "ab")
	ok(t, "", "search", "vulnerability", "--exploited", "--severity", "high")
	refused(t, "id, severity or exploited", "search", "vulnerability")
	refused(t, "invalid versions", "search", "component", "x", "--version", "<")
}
