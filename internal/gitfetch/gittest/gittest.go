// Package gittest serves a git repository over HTTPS on this machine. It needs the git
// program, only for the tests.
package gittest

import (
	"crypto/x509"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Token is the password of the private repositories.
const Token = "s3cret-git-token"

// Repo is a repository and its server. The URL is on 127.0.0.1.
type Repo struct {
	URL   string
	Dir   string
	Pool  *x509.CertPool
	t     testing.TB
	mu    sync.Mutex
	auths []string
}

// New starts a server with an empty repository. If private, it wants Token.
func New(t testing.TB, private bool) *Repo {
	t.Helper()
	r := &Repo{t: t, Dir: filepath.Join(t.TempDir(), "demo.git")}
	r.run("", "init", "-q", "-b", "main", r.Dir)
	backend := &cgi.Handler{
		Path: filepath.Join(r.run("", "--exec-path"), "git-http-backend"),
		Env:  []string{"GIT_PROJECT_ROOT=" + filepath.Dir(r.Dir), "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null"},
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		_, pw, ok := q.BasicAuth()
		r.mu.Lock()
		r.auths = append(r.auths, pw)
		r.mu.Unlock()
		if private && (!ok || pw != Token) {
			w.Header().Set("WWW-Authenticate", "Basic")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, q)
	}))
	t.Cleanup(srv.Close)
	r.URL = srv.URL + "/demo.git"
	r.Pool = x509.NewCertPool()
	r.Pool.AddCert(srv.Certificate())
	return r
}

// Passwords returns those received, "" for the requests without.
func (r *Repo) Passwords() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.auths...)
}

func (r *Repo) run(dir string, args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// Git runs a git command in the repository.
func (r *Repo) Git(args ...string) string {
	r.t.Helper()
	return r.run(r.Dir, args...)
}

// Commit adds the files and returns the ID of the commit.
func (r *Repo) Commit(files map[string]string) string {
	r.t.Helper()
	for name, content := range files {
		p := filepath.Join(r.Dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
	r.Git("add", "-A")
	r.Git("commit", "-q", "-m", "change")
	return r.Git("rev-parse", "HEAD")
}
