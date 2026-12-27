package servercli

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
)

// From a server on the Internet to one that is not.
func TestSnapshot(t *testing.T) {
	database(t)
	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good := func(args ...string) string {
		t.Helper()
		code, out, errs := run(t, "", args...)
		if code != 0 {
			t.Fatalf("%v: %d %s", args, code, errs)
		}
		return out
	}
	bad := func(want string, args ...string) {
		t.Helper()
		if code, _, errs := run(t, "", args...); code != 2 || !strings.Contains(errs, want) {
			t.Errorf("%v: %d %q, want %q", args, code, errs, want)
		}
	}
	write("chark-server.yml", "listen: 127.0.0.1:0\ndata_dir: data\n"+vulntest.New(t).Config())
	if out := good("vulndb", "keygen", "k"); !strings.Contains(out, "must stay secret") {
		t.Errorf("keygen: %s", out)
	}
	if st, err := os.Stat("k"); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("private key: %v, %v", st.Mode(), err)
	}
	bad("exists", "vulndb", "keygen", "k")
	bad("no vulnerability data", "vulndb", "export", "--key", "k", "s.gz")
	good("vulndb", "update")
	bad("not a private key", "vulndb", "export", "--key", "k.pub", "s.gz")
	bad("no such file", "vulndb", "export", "--key", "none", "s.gz")
	for range 2 { // over the old one too
		if out := good("vulndb", "export", "--key", "k", "s.gz"); !strings.Contains(out, "6 feeds") {
			t.Errorf("export: %s", out)
		}
	}
	good("vulndb", "verify", "--key", "k.pub", "s.gz")
	before := good("vulndb", "status")

	t.Setenv(config.DatabaseURLEnv, pgtest.URL(t))
	good("vulndb", "keygen", "other")
	bad("signature of the snapshot is not valid", "vulndb", "import", "--key", "other.pub", "s.gz")
	bad("not a public key", "vulndb", "import", "--key", "k", "s.gz")
	b, err := os.ReadFile("s.gz")
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)/2] ^= 1
	write("changed.gz", string(b))
	sig, err := os.ReadFile("s.gz.sig")
	if err != nil {
		t.Fatal(err)
	}
	write("changed.gz.sig", string(sig))
	bad("signature of the snapshot is not valid", "vulndb", "import", "--key", "k.pub", "changed.gz")
	bad("signature of the snapshot is not valid", "vulndb", "verify", "--key", "k.pub", "changed.gz")
	bad("no such file", "vulndb", "verify", "--key", "k.pub", "k")
	if out := good("vulndb", "status"); !strings.Contains(out, "no vulnerability data") {
		t.Errorf("loaded without a valid signature: %s", out)
	}
	if after := good("vulndb", "import", "--key", "k.pub", "s.gz"); after != before {
		t.Errorf("import:\n%s\nwant\n%s", after, before)
	}
	if left, _ := os.ReadDir("data/vulndb"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// Exported again from the copy, the content is the same.
	good("vulndb", "export", "--key", "k", "again.gz")
	if !bytes.Equal(content(t, "s.gz"), content(t, "again.gz")) {
		t.Error("the copy is not the same")
	}
	bad("no such file", "vulndb", "export", "--key", "k", "none/s.gz")
	write("chark-server.yml", "nope: 1")
	bad("nope", "vulndb", "export", "--key", "k", "s.gz")
	bad("nope", "vulndb", "import", "--key", "k.pub", "s.gz")
}

// content of a snapshot without the header, which has its date.
func content(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := bytes.Cut(b, []byte("\n"))
	return rest
}
