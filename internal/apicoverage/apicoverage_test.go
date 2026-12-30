package apicoverage

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
)

// The names that are recognized cannot become fewer. With CHARK_API_COVERAGE=1 it shows the
// measure, and with a library as the value also the names that are missing.
func TestCoverage(t *testing.T) {
	libs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	show := os.Getenv("CHARK_API_COVERAGE")
	for _, l := range libs {
		r, err := l.Measure(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", l.ID, err)
		}
		if show != "" {
			t.Logf("%-10s  %-60s %4d/%-4d %5.1f%%  %d taken for another", l.Language, l.Package, r.Found, r.Total(), r.Percent(), len(r.Wrong))
		}
		if show == l.ID {
			for _, a := range r.Missing {
				t.Logf("missing: %s", a)
			}
			t.Logf("taken for another:\n%s", strings.Join(r.Wrong, "\n"))
		}
		if r.Total() == 0 {
			t.Errorf("%s: no names to count", l.ID)
		}
		if r.Percent() < l.Min {
			t.Errorf("%s: %.1f%% of the names are recognized, they were at least %.1f%%: see make crypto-coverage", l.ID, r.Percent(), l.Min)
		}
	}
}

func archive(t *testing.T, files ...string) (tgz, zipped []byte) {
	t.Helper()
	var a, b bytes.Buffer
	g := gzip.NewWriter(&a)
	tw, zw := tar.NewWriter(g), zip.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		if err := tw.WriteHeader(&tar.Header{Name: files[i], Mode: 0o600, Size: int64(len(files[i+1]))}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(files[i+1]))
		w, err := zw.Create(files[i])
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(files[i+1]))
	}
	if err := errors.Join(tw.Close(), g.Close(), zw.Close()); err != nil {
		t.Fatal(err)
	}
	return a.Bytes(), b.Bytes()
}

func TestExtract(t *testing.T) {
	tgz, zipped := archive(t, "p-1/src/lib/hashes.py", "class MD5:\nclass SHA1:\n  def x\n", "p-1/src/lib/test_a.py", "class No:\n", "p-1/src/lib/sub/AES.class", "")
	files := map[string][]byte{"/p.tgz": tgz, "/p.zip": zipped, "/One.java": []byte(`ps("Cipher", "AES")`)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	source := func(p string) Source {
		sum := sha256.Sum256(files[p])
		return Source{srv.URL + p, hex.EncodeToString(sum[:])}
	}
	names := []Names{
		{Files: `/src/(lib)/(\w*/)?(\w+)\.py$`, Module: "$1..$3", Not: "test_", Match: `^class (\w+)`},
		{Files: `/sub/(?P<name>\w+)\.class$`, Module: "sub"},
	}
	for _, p := range []string{"/p.tgz", "/p.zip"} {
		got, err := Library{Sources: []Source{source(p)}, Names: names}.Extract(t.Context(), srv.Client())
		if want := []API{{"lib.hashes", "MD5"}, {"lib.hashes", "SHA1"}, {"sub", "AES"}}; err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v %v", p, got, err)
		}
	}
	got, err := Library{Sources: []Source{source("/One.java")}, Names: []Names{{Files: `\.java$`, Match: `"(\w+)", "(\w+)"`, Name: "$1.$2"}}}.Extract(t.Context(), srv.Client())
	if err != nil || len(got) != 1 || got[0].String() != "Cipher.AES" {
		t.Errorf("a file: %v %v", got, err)
	}
	for _, l := range []Library{
		{Sources: []Source{{srv.URL + "/p.tgz", "00"}}},
		{Sources: []Source{source("/missing")}},
		{Sources: []Source{{"http://127.0.0.1:1/", ""}}},
		{Sources: []Source{{"%", ""}}},
		{Sources: []Source{source("/p.tgz")}, Names: []Names{{Files: "("}}},
		{Sources: []Source{source("/p.tgz")}, Names: []Names{{Not: "("}}},
		{Sources: []Source{source("/p.tgz")}, Names: []Names{{Match: "("}}},
	} {
		if got, err := l.Extract(t.Context(), srv.Client()); err == nil {
			t.Errorf("%+v: %v", l, got)
		}
	}
}

func TestAlgorithms(t *testing.T) {
	for text, want := range map[string]string{
		"EVP_aes_128_gcm":    "AES",
		"HMACSHA256":         "SHA-2 HMAC",
		"BCryptOpen":         "bcrypt",
		"webcrypto.js":       "",
		"SCryptParameters":   "scrypt",
		"TripleDESCryptoX":   "DES",
		"ECDiffieHellman":    "ECDH",
		"FFDH":               "DH",
		"Ed25519PrivateKey":  "25519",
		"description of dsn": "",
	} {
		if got := strings.Join(algorithms(text), " "); got != want {
			t.Errorf("%s: %q, not %q", text, got, want)
		}
	}
}

func TestMeasure(t *testing.T) {
	l := Library{ID: "pynacl", File: "x.py", Use: "x = 1", Skip: []Skip{{Match: "Box"}}}
	r, err := l.Measure(t.Context())
	if err != nil || r.Found != 0 || r.Percent() != 0 || len(r.Missing) == 0 || slices.ContainsFunc(r.Missing, func(a API) bool { return strings.Contains(a.Name, "Box") }) {
		t.Errorf("%+v %v", r, err)
	}
	l.Use = "import hashlib\nhashlib.md5()" // something else
	if r, err := l.Measure(t.Context()); err != nil || len(r.Wrong) == 0 {
		t.Errorf("%+v %v", r, err)
	}
	l.Skip = []Skip{{Match: "("}}
	if _, err := l.Measure(t.Context()); err == nil {
		t.Error("an expression that is wrong")
	}
	if _, err := (Library{ID: "none"}).Measure(t.Context()); err == nil {
		t.Error("a library without names")
	}
	if (Result{}).Percent() != 0 {
		t.Error("percent of nothing")
	}
}
