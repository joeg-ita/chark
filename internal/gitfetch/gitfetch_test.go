package gitfetch

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/gitfetch/gittest"
)

func local(r *gittest.Repo) Config {
	return Config{Enabled: true, PrivateHosts: []string{"127.0.0.1"}, MaxSize: 10 << 20, RootCAs: r.Pool}
}

func fetch(t *testing.T, cfg Config, url, ref string, cred *Credential) (Result, string, error) {
	t.Helper()
	work := t.TempDir()
	dst := filepath.Join(work, "tree")
	res, err := New(cfg).Fetch(context.Background(), url, ref, cred, filepath.Join(work, "git"), dst)
	if _, serr := os.Stat(filepath.Join(work, "git")); !errors.Is(serr, os.ErrNotExist) {
		t.Errorf("the git directory was left: %v", serr)
	}
	return res, dst, err
}

func read(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Error(err)
	}
	return string(b)
}

func TestFetchRefs(t *testing.T) {
	t.Parallel()
	r := gittest.New(t, false)
	first := r.Commit(map[string]string{"go.mod": "one"})
	r.Git("tag", "light")
	r.Git("tag", "-a", "v1.0", "-m", "release")
	r.Git("checkout", "-q", "-b", "feature/x")
	feature := r.Commit(map[string]string{"go.mod": "two", "sub/dir/f.txt": "deep"})
	r.Git("checkout", "-q", "main")
	last := r.Commit(map[string]string{"go.mod": "three"})
	for ref, want := range map[string][2]string{
		"":                     {last, "three"},
		"main":                 {last, "three"},
		"refs/heads/main":      {last, "three"},
		last:                   {last, "three"}, // a tip can be asked for by its ID
		"light":                {first, "one"},
		"v1.0":                 {first, "one"}, // an annotated tag
		"feature/x":            {feature, "two"},
		"refs/tags/v1.0":       {first, "one"},
		"refs/heads/feature/x": {feature, "two"},
	} {
		res, dir, err := fetch(t, local(r), r.URL, ref, nil)
		if err != nil {
			t.Errorf("%q: %v", ref, err)
			continue
		}
		if res.Commit != want[0] || read(t, dir, "go.mod") != want[1] || len(res.Warnings) != 0 {
			t.Errorf("%q: %+v", ref, res)
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			t.Errorf("%q: .git is in the tree", ref)
		}
	}
	if _, _, err := fetch(t, local(r), r.URL, "nope", nil); !errors.Is(err, ErrNoRef) {
		t.Errorf("missing ref: %v", err)
	}
	r.Git("commit", "-q", "--allow-empty", "-m", "newer")
	if _, _, err := fetch(t, local(r), r.URL, last, nil); !errors.Is(err, ErrCommit) {
		t.Errorf("commit that is not a tip: %v", err)
	}
	r.Git("config", "uploadpack.allowReachableSHA1InWant", "true")
	if res, _, err := fetch(t, local(r), r.URL, last, nil); err != nil || res.Commit != last {
		t.Errorf("commit that the server allows: %+v, %v", res, err)
	}
	r.Git("tag", "tree", "HEAD^{tree}")
	if _, _, err := fetch(t, local(r), r.URL, "tree", nil); !errors.Is(err, ErrNoRef) {
		t.Errorf("tag of a tree: %v", err)
	}
}

func TestFetchSpecialFiles(t *testing.T) {
	t.Parallel()
	r := gittest.New(t, false)
	if err := os.Symlink("/etc/passwd", filepath.Join(r.Dir, "link")); err != nil {
		t.Fatal(err)
	}
	c := r.Commit(map[string]string{
		"run.sh": "#!/bin/sh",
		"big":    strings.Repeat("x", 100_000),
		"model":  "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n",
	})
	r.Git("update-index", "--add", "--cacheinfo", "160000,"+c+",vendored")
	r.Git("update-index", "--chmod=+x", "run.sh")
	r.Git("commit", "-q", "-m", "submodule")
	res, dir, err := fetch(t, local(r), r.URL, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 3 || !strings.Contains(strings.Join(res.Warnings, "\n"), "LFS are not downloaded: 1") {
		t.Errorf("warnings = %q", res.Warnings)
	}
	for _, name := range []string{"link", "vendored"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s was created", name)
		}
	}
	if st, err := os.Stat(filepath.Join(dir, "run.sh")); err != nil || st.Mode()&0o100 == 0 {
		t.Errorf("run.sh is not executable: %v, %v", st, err)
	}
	if len(read(t, dir, "big")) != 100_000 {
		t.Error("big was truncated")
	}
}

func TestPrivateRepository(t *testing.T) {
	t.Parallel()
	r := gittest.New(t, true)
	r.Commit(map[string]string{"a": "a"})
	if _, _, err := fetch(t, local(r), r.URL, "", &Credential{"git", gittest.Token}); err != nil {
		t.Error(err)
	}
	for _, c := range []*Credential{nil, {"git", "wrong"}} {
		if _, _, err := fetch(t, local(r), r.URL, "", c); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v: %v", c, err)
		}
	}
}

func TestSizeLimit(t *testing.T) {
	t.Parallel()
	r := gittest.New(t, false)
	r.Commit(map[string]string{"zeros": strings.Repeat("\x00", 5<<20)}) // tiny once compressed
	cfg := local(r)
	cfg.MaxSize = 1 << 20
	if _, _, err := fetch(t, cfg, r.URL, "", nil); !errors.Is(err, ErrTooLarge) {
		t.Errorf("files: %v", err)
	}
	cfg.MaxSize = 200
	if _, _, err := fetch(t, cfg, r.URL, "", nil); !errors.Is(err, ErrTooLarge) {
		t.Errorf("download: %v", err)
	}
}

// Redirects: where they lead is subject to the same checks, and the token does not follow.
func TestRedirects(t *testing.T) {
	t.Parallel()
	r := gittest.New(t, false)
	r.Commit(map[string]string{"a": "a"})
	from := func(to string) (string, *x509.CertPool) {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			http.Redirect(w, q, to+q.URL.Path+"?"+q.URL.RawQuery, http.StatusFound)
		}))
		t.Cleanup(s.Close)
		return s.URL + "/demo.git", r.Pool
	}
	base := strings.TrimSuffix(r.URL, "/demo.git")
	url, _ := from(base)
	if _, _, err := fetch(t, local(r), url, "", &Credential{"git", gittest.Token}); err != nil {
		t.Errorf("allowed redirect: %v", err)
	}
	if got := r.Passwords(); len(got) == 0 || slices.ContainsFunc(got, func(p string) bool { return p != "" }) {
		t.Errorf("the token was sent to another origin: %q", got)
	}
	url, _ = from(strings.Replace(base, "127.0.0.1", "localhost", 1))
	if _, _, err := fetch(t, local(r), url, "", nil); !errors.Is(err, ErrNotPublic) {
		t.Errorf("redirect to a private address: %v", err)
	}
	cfg := local(r)
	cfg.AllowedHosts = []string{"127.0.0.1"}
	if _, _, err := fetch(t, cfg, url, "", nil); !errors.Is(err, ErrHost) {
		t.Errorf("redirect to a host not allowed: %v", err)
	}
	url, _ = from("http://127.0.0.1:1")
	if _, _, err := fetch(t, local(r), url, "", nil); err == nil {
		t.Error("redirect to http followed")
	}
}

func TestConnectionErrors(t *testing.T) {
	t.Parallel()
	r := gittest.New(t, false)
	cfg := local(r)
	// The name is public, its address is not: this is what DNS rebinding looks like.
	if _, _, err := fetch(t, cfg, strings.Replace(r.URL, "127.0.0.1", "localhost", 1), "", nil); !errors.Is(err, ErrNotPublic) {
		t.Errorf("localhost: %v", err)
	}
	if _, _, err := fetch(t, cfg, "https://127.0.0.1:1/x", "", nil); !errors.Is(err, ErrConnection) || strings.Contains(err.Error(), "127") {
		t.Errorf("closed port: %v", err)
	}
	if _, _, err := fetch(t, cfg, r.URL, "", nil); err == nil {
		t.Error("empty repository accepted")
	}
	cfg.RootCAs = nil
	if _, _, err := fetch(t, cfg, r.URL, "", nil); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("untrusted certificate: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(local(r)).Fetch(ctx, r.URL, "", nil, filepath.Join(t.TempDir(), "g"), filepath.Join(t.TempDir(), "d")); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

func TestCheck(t *testing.T) {
	f := New(Config{Enabled: true})
	for url, host := range map[string]string{
		"https://github.com/a/b.git":      "github.com",
		"https://GitHub.com:443/a/b":      "github.com",
		"https://git.corp.example:8443/x": "git.corp.example:8443",
	} {
		if got, err := f.Check(url, "v1.0"); got != host || err != nil {
			t.Errorf("%s: %q, %v", url, got, err)
		}
	}
	for _, url := range []string{"", "http://github.com/a", "file:///etc", "git://github.com/a", "ssh://git@github.com/a", "git@github.com:a/b",
		"https://user:hunter2@github.com/a", "https://user@github.com/a", "https:///a", "https://github.com", "https://github.com/",
		"https://github.com/a?x=1", "https://github.com/a?", "https://github.com/a#b", "https://[::1]/a", "https://a..b/x", "https://h:0/x",
		"https://user:hunter2@%zz/a", "https://github.com/" + strings.Repeat("a", 2000)} {
		if _, err := f.Check(url, ""); !errors.Is(err, ErrURL) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", url, err)
		}
	}
	for _, ref := range []string{"-x", "a b", "a..b", "a\nb", "~", strings.Repeat("a", 300)} {
		if _, err := f.Check("https://github.com/a", ref); !errors.Is(err, ErrRef) {
			t.Errorf("ref %q: %v", ref, err)
		}
	}
	if _, err := New(Config{Enabled: true, AllowedHosts: []string{"github.com"}}).Check("https://gitlab.com/a", ""); !errors.Is(err, ErrHost) {
		t.Errorf("host: %v", err)
	}
	if _, err := New(Config{}).Check("https://github.com/a", ""); !errors.Is(err, ErrDisabled) {
		t.Errorf("disabled: %v", err)
	}
	for url, want := range map[string]string{"https://h/a/demo.git": "demo", "https://h/a/b/": "b", "%zz": ""} {
		if got := Name(url); got != want {
			t.Errorf("name of %s = %q", url, got)
		}
	}
}

func TestKey(t *testing.T) {
	for _, u := range []string{"https://h.example/a/B", "https://H.example/a/B.git", "https://h.example:443/a/B/", "https://h.example/a/B.git/"} {
		if got := Key(u); got != "h.example/a/B" {
			t.Errorf("%s: %q", u, got)
		}
	}
	if Key("https://h/a/B") == Key("https://h/a/b") || Key("https://h/a") == Key("https://h:8443/a") {
		t.Error("different repositories have the same key")
	}
}

func TestPublicAddress(t *testing.T) {
	for _, a := range []string{"140.82.121.4", "1.1.1.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"} {
		if !public(netip.MustParseAddr(a)) {
			t.Errorf("%s is public", a)
		}
	}
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "0.1.2.3",
		"198.18.0.1", "192.0.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "2001:0:1::", "2001:db8::1", "::127.0.0.1"} {
		if public(netip.MustParseAddr(a)) {
			t.Errorf("%s is not public", a)
		}
	}
}
