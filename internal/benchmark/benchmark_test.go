package benchmark

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestFamily(t *testing.T) {
	for name, want := range map[string]string{
		"AES-256-GCM": "AES", "aes128-cbc": "AES", "A256GCM": "AES", "SHA256withRSA": "RSA", "RS256": "RSA", "RSASSA-PSS": "RSA", "SHA256withECDSA": "EC", "ES256": "EC", "secp256k1": "EC", "ECDH": "EC", "P-256": "EC",
		"Ed25519": "EdDSA", "X25519": "X25519", "X25519MLKEM768": "ML-KEM", "ML-DSA-65": "ML-DSA", "SLH-DSA-SHA2-128s": "SLH-DSA", "DSA": "DSA", "SHA1withDSA": "DSA", "DH": "DH", "FFDH": "DH", "ffdhe2048": "DH",
		"HMAC-SHA-256": "HMAC", "HS256": "HMAC", "PBKDF2WithHmacSHA1": "PBKDF2", "HKDF-SHA-256": "HKDF", "AES-CMAC": "CMAC", "ChaCha20-Poly1305": "ChaCha20", "XSalsa20-Poly1305": "Salsa20", "Poly1305": "Poly1305",
		"DESede/CBC": "3DES", "3DES": "3DES", "DES-ECB": "DES", "RC4": "RC4", "ARC4": "RC4", "SHA-1": "SHA-1", "SHA": "SHA-1", "SHA-384": "SHA-2", "SHA-512/256": "SHA-2", "SHA3-256": "SHA-3", "SHA3-384": "SHA-3", "SHAKE128": "SHA-3", "MD5": "MD5",
		"BLAKE2b": "BLAKE2", "signature chosen at run time": "", "SecureRandom": "", "TLSv1.3": "",
	} {
		if got, known := Family(name); got != want || !known {
			t.Errorf("%s: %q, %v; want %q", name, got, known, want)
		}
	}
	if _, known := Family("Frobnicate"); known {
		t.Error("an unknown name is known")
	}
	// Every family can be written in a reference, and is what its own name means.
	for _, f := range families {
		if got, _ := Family(f.Family); got != f.Family {
			t.Errorf("%s is %q", f.Family, got)
		}
	}
}

// The names of chark are in the list too: otherwise its score would stop.
func TestFamilyOfTheNamesOfChark(t *testing.T) {
	b, err := os.ReadFile("../kb/algorithms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	list, _, _ := strings.Cut(string(b), "\ncurves:")
	names := regexp.MustCompile(`(?m)^  - \{name: "?([^,"}]+)`).FindAllStringSubmatch(list, -1)
	if len(names) < 100 {
		t.Fatalf("%d names", len(names))
	}
	var missing []string
	for _, n := range names {
		if _, known := Family(n[1]); !known {
			missing = append(missing, n[1])
		}
	}
	if len(missing) > 0 {
		t.Errorf("not in families.yaml: %s", strings.Join(missing, ", "))
	}
}

func TestInScope(t *testing.T) {
	p := Project{Exclude: []string{"legacy/**"}}
	for file, want := range map[string]bool{"src/a.py": true, "Main.java": true, "src/Contest.java": true, "latest.go": true, "README.md": false, "src/tests/a.py": false, "Vendor/a.go": false, "a_test.go": false, "x.spec.ts": false,
		"test_a.py": false, "AppTest.java": false, "lib/jquery.min.js": false, "legacy/old.c": false} {
		if got := p.InScope(file); got != want {
			t.Errorf("%s: %v", file, got)
		}
	}
}

const document = `{"bomFormat":"CycloneDX","components":[
	{"name":"requests","type":"library","components":[{"name":"MD5","cryptoProperties":{"assetType":"algorithm"},"evidence":{"occurrences":[{"location":"/src/a.py#12"},{"location":"/src/a.py#12"},{"location":"tests/a.py","line":3}]}}]},
	{"name":"AES-256-GCM","cryptoProperties":{"assetType":"algorithm"},"evidence":{"occurrences":[{"location":"./b.py","line":7},{"location":"b.py:9"}]}},
	{"name":"SHA-1","cryptoProperties":{"assetType":"algorithm"},"evidence":{"occurrences":[{"location":"b.py","line":1}]}},
	{"name":"RC4","cryptoProperties":{"assetType":"algorithm"}},
	{"name":"HKDF","cryptoProperties":{"assetType":"algorithm"},"evidence":{"occurrences":[{"location":"a.py","line":2}]}},
	{"name":"TLS","cryptoProperties":{"assetType":"protocol"}}]}`

func TestFindings(t *testing.T) {
	f, err := Findings(strings.NewReader(document), "/src/")
	if err != nil || len(f) != 5 {
		t.Fatalf("%+v, %v", f, err)
	}
	if got := strings.Join(f[0].Places, " ") + "|" + strings.Join(f[2].Places, " "); got != "b.py:7 b.py:9|a.py:12 tests/a.py:3" {
		t.Errorf("places: %s", got)
	}
	for _, bad := range []string{"", "{}", `{"bomFormat":"CycloneDX","components":[1]}`} {
		if _, err := Findings(strings.NewReader(bad), ""); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

type fixture struct {
	t         *testing.T
	dir, work string
	github    string
	fetch     func(ctx context.Context, url, commit, tmp, dir string) error
}

func (f *fixture) run(args ...string) (int, string) {
	f.t.Helper()
	var out bytes.Buffer
	c := &CLI{Stdout: &out, Stderr: &out, Now: func() time.Time { return time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC) }, GitHub: f.github, Fetch: f.fetch}
	return c.Run(context.Background(), append([]string{"-d", f.dir}, args...)), out.String()
}

func (f *fixture) ok(args ...string) string {
	f.t.Helper()
	code, out := f.run(args...)
	if code != 0 {
		f.t.Fatalf("%v: %d %s", args, code, out)
	}
	return out
}

func (f *fixture) refused(want string, args ...string) {
	f.t.Helper()
	if code, out := f.run(args...); code != 2 || !strings.Contains(out, want) {
		f.t.Errorf("%v: %d, no %q in %s", args, code, want, out)
	}
}

func (f *fixture) write(name, content string) string {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	return name
}

func setup(t *testing.T) *fixture {
	f := &fixture{t: t, dir: t.TempDir(), work: t.TempDir()}
	f.write(f.dir+"/projects.yaml", "seed: abcdefgh\ndate: 2027-01-01\nprojects:\n  - {id: one, url: https://example.com/one, commit: c1, language: Python, group: encryption, stars: 1}\n  - {id: two, url: https://example.com/two, commit: c2, language: Go, group: ordinary, stars: 1}\n")
	f.fetch = func(_ context.Context, url, commit, _, dir string) error {
		f.write(dir+"/a.py", "x")
		f.write(dir+"/b.py", "x")
		f.write(dir+"/tests/a.py", "x")
		return nil
	}
	return f
}

const reference = `project: one
author: Somebody Else
independent: true
date: 2027-01-02
unread: []
uses:
  - {file: a.py, family: MD5, lines: [12]}
  - {file: b.py, family: AES, lines: [7, 9]}
  - {file: b.py, family: RSA}
  - {file: a.py, family: HKDF, doubtful: only in a comment}
`

func TestFromTheProjectsToTheScore(t *testing.T) {
	f := setup(t)
	src := f.work + "/src"
	if out := f.ok("fetch", src); strings.Count(out, "\n") != 2 {
		t.Errorf("fetch: %s", out)
	}
	if out := f.ok("fetch", src); out != "" {
		t.Errorf("downloaded again: %s", out)
	}
	if out := f.ok("check"); !strings.Contains(out, "one: not begun") || !strings.Contains(out, "0 of 2") {
		t.Errorf("check: %s", out)
	}
	if out := f.ok("sheet", "one", src+"/one"); !strings.Contains(out, "2 files to read") {
		t.Errorf("sheet: %s", out)
	}
	f.refused("already there", "sheet", "one", src+"/one")
	f.refused("no project", "sheet", "three", src+"/one")
	f.refused("no source file", "sheet", "two", t.TempDir())
	doc := f.write(f.work+"/bom.json", document)
	add := func(tool string, more ...string) []string {
		return append([]string{"add", tool, "one", "--version", "1.0", "--command", "tool ."}, more...)
	}
	// Nobody knows the results before the reference is finished.
	f.refused("the reference comes before the results", add("alpha", doc)...)
	f.refused("2 files are still to read", "check")

	file := f.dir + "/reference/one.yaml"
	f.write(file, reference)
	f.ok(add("alpha", doc, "--root", "/src")...)
	f.refused("the document is required", add("beta")...)
	f.refused("needs a reason", add("beta", "--status", "failed")...)
	f.refused("not a name for a tool", add("../x", doc)...)
	f.refused("no such file", add("beta", "missing.json")...)
	f.refused("EOF", add("beta", f.write(f.work+"/empty.json", ""))...)
	f.ok(add("beta", "--status", "unsupported", "--reason", "it does not read Python")...)

	out := f.ok("score", "-v")
	for _, want := range []string{"1 projects of 2, written by Somebody Else", "| alpha | 1 | 2 | 1 | 1 | 67% | 67% | 67%, 67% |", "| alpha | 0 | 0 | 0 | 0 | – | – | –, – |", "| one | Python | encryption | 2 / 1 / 1 | unsupported |",
		"wrong: b.py:1 SHA-1 (SHA-1)", "missed: b.py RSA", "1 outside the files to read, 1 doubtful, 1 without a place", "unsupported: it does not read Python"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "Not independent") {
		t.Error("the reference is independent")
	}

	// A correction is written as such: both figures remain.
	f.write(file, strings.Replace(reference, "family: RSA}", "family: RSA}\n  - {file: b.py, family: SHA-1}", 1))
	f.refused("the reference of one changed after alpha ran", "score")
	f.write(file, strings.Replace(strings.Replace(reference, "independent: true", "independent: false", 1), "family: RSA}",
		"family: RSA, removed: {date: 2027-01-03, reason: it is only a name}}\n  - {file: b.py, family: SHA-1, added: {date: 2027-01-03, reason: a call that was not seen}}", 1))
	if out := f.ok("score"); !strings.Contains(out, "| alpha | 1 | 3 | 0 | 0 | 100% | 100% | 67%, 67% |") || !strings.Contains(out, "Not independent") {
		t.Errorf("corrected:\n%s", out)
	}

	// What is missing or not known never counts silently.
	f.write(f.dir+"/results/alpha/one.yaml", strings.Replace(read1(t, f.dir+"/results/alpha/one.yaml"), "name: RC4", "name: Frobnicate", 1))
	if err := os.Remove(f.dir + "/results/beta/one.yaml"); err != nil {
		t.Fatal(err)
	}
	f.refused("not in families.yaml: Frobnicate", "score")
	f.refused("beta did not run on one", "score")
}

func read1(t *testing.T, file string) string {
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReferenceMistakes(t *testing.T) {
	f := setup(t)
	for want, change := range map[string][2]string{
		"unknown family":              {"MD5", "Frob"},
		"not among the files to read": {"file: a.py, family: MD5", "file: tests/a.py, family: MD5"},
		"there twice":                 {"family: RSA", "family: AES"},
		"needs a date and a reason":   {"family: RSA", "family: RSA, added: {date: 2027-01-03, reason: ''}"},
		"added and removed":           {"family: RSA", "family: RSA, added: {date: 2027-01-03, reason: x}, removed: {date: 2027-01-03, reason: x}"},
		"author and date":             {"Somebody Else", "''"},
		"project is":                  {"project: one", "project: two"},
		"field nope not found":        {"unread: []", "unread: []\nnope: 1"},
	} {
		f.write(f.dir+"/reference/one.yaml", strings.Replace(reference, change[0], change[1], 1))
		f.refused(want, "check")
	}
	f.write(f.dir+"/projects.yaml", "projects: [{id: ../x}]")
	f.refused("is not an ID", "check")
	f.fetch = func(context.Context, string, string, string, string) error { return errors.New("no network") }
	f.write(f.dir+"/projects.yaml", "projects: [{id: one}]")
	f.refused("no network", "fetch", f.work+"/x")
	if left, _ := os.ReadDir(f.work + "/x"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if code, out := f.run("--help"); code != 0 || !strings.Contains(out, "score") {
		t.Errorf("help: %d %s", code, out)
	}
}

func TestDraw(t *testing.T) {
	f := setup(t)
	f.refused("has projects already", "draw", "--seed", "abcdefgh")
	if err := os.Remove(f.dir + "/projects.yaml"); err != nil {
		t.Fatal(err)
	}
	refuse, truncated := false, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := `{"sha":"c0ffee"}`
		switch {
		case refuse:
			w.WriteHeader(http.StatusForbidden)
		case strings.HasPrefix(r.URL.Path, "/search/"):
			if q := r.URL.Query().Get("q"); !strings.Contains(q, `language:"Go"`) || !strings.Contains(q, "pushed:>=2026-01-02") {
				t.Errorf("query: %s", q)
			}
			answer = `{"items":[{"full_name":"a/big","default_branch":"main"},{"full_name":"a/lib","default_branch":"main"},{"full_name":"a/app","html_url":"https://github.com/a/app","default_branch":"main","stargazers_count":900},
				{"full_name":"b/app","html_url":"https://github.com/b/app","default_branch":"main"},{"full_name":"rclone/rclone","default_branch":"master"}]}`
		case strings.Contains(r.URL.Path, "/a/big/git/trees/"):
			answer = `{"tree":[{"path":"a.go","type":"blob","size":900000}]}`
		case strings.Contains(r.URL.Path, "/git/trees/"):
			answer = `{"tree":[{"path":"a.go","type":"blob","size":9},{"path":"b.go","type":"blob","size":9},{"path":"c.go","type":"blob"},{"path":"d.go","type":"blob"},{"path":"e.go","type":"blob"}]}`
			if truncated {
				answer = `{"truncated":true}`
			}
		case strings.HasPrefix(r.URL.Path, "/repos/rclone"), strings.HasPrefix(r.URL.Path, "/repos/a/lib"):
			t.Errorf("asked for %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	f.github = srv.URL
	f.refused("at least 8", "draw", "--seed", "short", "--language", "Go")
	f.refused("the reason is required", "draw", "--seed", "abcdefgh", "--skip", "a/lib")
	refuse = true
	f.refused("GITHUB_TOKEN", "draw", "--seed", "abcdefgh", "--language", "Go")
	refuse, truncated = false, true
	draw := []string{"draw", "--seed", "abcdefgh", "--language", "Go", "--skip", "A/lib=a library of cryptography"}
	if out := f.ok(draw...); !strings.Contains(out, "Go, encryption: no project fits") {
		t.Errorf("draw: %s", out)
	}
	truncated = false
	f.ok(draw...)
	s, err := Dir(f.dir).Selection()
	if err != nil || len(s.Projects) != 2 || s.Projects[0].URL == s.Projects[1].URL || s.Projects[0].ID != "app" || s.Projects[1].ID != strings.Split(s.Projects[1].URL, "/")[3]+"-app" || s.Projects[0].Commit != "c0ffee" || s.Date != "2027-01-02" {
		t.Errorf("%+v, %v", s, err)
	}
	if !strings.Contains(read1(t, f.dir+"/projects.yaml"), "a library of cryptography") {
		t.Error("what was left out is not written")
	}
	f.refused("has projects already", draw...)
}

// The files in the repository are always valid.
func TestRepository(t *testing.T) {
	d := Dir("../../benchmark")
	s, err := d.Selection()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range s.Projects {
		if _, err := d.Reference(p); err != nil && !errors.Is(err, os.ErrNotExist) && !strings.Contains(err.Error(), "still to read") {
			t.Error(err)
		}
	}
}
