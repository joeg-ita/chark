package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/pkg/api"
)

// silentServer accepts connections and never answers. asked receives a value for each one.
func silentServer(t *testing.T) (url string, asked chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	asked = make(chan struct{}, 10)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
			asked <- struct{}{}
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return "https://" + ln.Addr().String() + "/demo.git", asked
}

func TestExitCodeError(t *testing.T) {
	if got := (exitCode{ExitPolicy, errors.New("policy violated")}).Error(); got != "policy violated" {
		t.Errorf("with a cause: %q", got)
	}
	if got := (exitCode{ExitPolicy, nil}).Error(); got != "exit 1" {
		t.Errorf("without a cause: %q", got)
	}
}

func TestLogLevelsAndFormat(t *testing.T) {
	for _, c := range []struct {
		g    Global
		want []string
	}{
		{Global{}, []string{"warn", "error"}},
		{Global{Quiet: true}, []string{"error"}},
		{Global{Verbose: []bool{true}}, []string{"info", "warn", "error"}},
		{Global{Verbose: []bool{true, true}}, []string{"debug", "info", "warn", "error"}},
		{Global{LogFormat: "json"}, []string{"warn", "error"}},
	} {
		var buf bytes.Buffer
		l := newLogger(&buf, c.g)
		l.Debug("m-debug")
		l.Info("m-info")
		l.Warn("m-warn")
		l.Error("m-error")
		out := buf.String()
		if n := strings.Count(out, "m-"); n != len(c.want) {
			t.Errorf("%+v: %d messages, want %v:\n%s", c.g, n, c.want, out)
		}
		for _, w := range c.want {
			if !strings.Contains(out, "m-"+w) {
				t.Errorf("%+v: no %s message", c.g, w)
			}
		}
		if strings.HasPrefix(out, "{") != (c.g.LogFormat == "json") {
			t.Errorf("%+v: wrong format:\n%s", c.g, out)
		}
	}
}

func TestWriteFileIsAtomic(t *testing.T) {
	dir := t.TempDir()
	path := write(t, filepath.Join(dir, "report.json"), "previous")
	boom := errors.New("boom")
	err := writeFile(path, 0o644, func(w io.Writer) error {
		_, err := io.WriteString(w, "half a rep")
		return errors.Join(err, boom)
	})
	if !errors.Is(err, boom) {
		t.Errorf("err = %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "previous" {
		t.Errorf("the previous report was damaged: %q", b)
	}
	if left, _ := os.ReadDir(dir); len(left) != 1 {
		t.Errorf("temporary file left behind: %v", left)
	}
	if err := writeFile(filepath.Join(path, "x"), 0o644, func(io.Writer) error { return nil }); err == nil {
		t.Error("report written under a file")
	}
}

func TestParseFormats(t *testing.T) {
	got, err := parseFormats([]string{"table", "a=x.json,b=/abs"}, "", "out")
	if err != nil || !slices.Equal(got, []output{{"table", ""}, {"a", "out/x.json"}, {"b", "/abs"}}) {
		t.Errorf("%v, %v", got, err)
	}
	for spec, msg := range map[string]string{"=x": "empty format", "a,b=-": "only one format"} {
		if _, err := parseFormats([]string{spec}, "", ""); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: %v", spec, err)
		}
	}
}

func TestPack(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"a.txt", "sub/b.txt", "node_modules/x/c.js", ".git/config", "bad\xff"} {
		if err := os.WriteFile(filepath.Join(t.TempDir(), "\xff"), nil, 0o600); err != nil && !utf8.ValidString(f) {
			continue // the file system of macOS has no such names
		}
		write(t, filepath.Join(dir, f), f)
	}
	if err := errors.Join(os.Symlink("/etc", filepath.Join(dir, "link")), os.Chmod(filepath.Join(dir, "a.txt"), 0o755)); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	var buf bytes.Buffer
	if err := pack(context.Background(), &buf, dir, []string{".git", "node_modules/**"}, gzip.BestSpeed, log); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		if h.Uname != "" || h.Name == "a.txt" && h.Mode != 0o755 {
			t.Errorf("header %+v", h)
		}
	}
	if !slices.Equal(names, []string{"a.txt", "sub/b.txt"}) {
		t.Errorf("sent %q", names)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if err := pack(stopped, io.Discard, dir, nil, gzip.BestSpeed, log); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
	if err := pack(context.Background(), io.Discard, filepath.Join(dir, "missing"), nil, gzip.NoCompression, log); err == nil {
		t.Error("missing directory accepted")
	}
}

func TestWait(t *testing.T) {
	var answer atomic.Value
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 { // a server that is restarting
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, answer.Load().(string))
	}))
	cl, err := client.New(srv.URL, "x")
	if err != nil {
		t.Fatal(err)
	}
	c := &CLI{Stderr: io.Discard, ctx: context.Background(), logger: slog.New(slog.DiscardHandler)}
	for body, msg := range map[string]string{
		`{"id":"S","status":"succeeded","finishedAt":"2027-01-01T00:00:00Z"}`:                     "",
		`{"id":"S","status":"failed","error":"no\u001b[31m","finishedAt":"2027-01-01T00:00:00Z"}`: "scan S failed: no [31m",
		`{"id":"S","status":"canceled","finishedAt":"2027-01-01T00:00:00Z"}`:                      "scan S was canceled",
	} {
		answer.Store(body)
		_, err := c.wait(cl, "web", api.Scan{ID: "S"})
		if msg == "" && err != nil || msg != "" && (err == nil || err.Error() != msg) {
			t.Errorf("%s: %v", body, err)
		}
	}
	srv.Close()
	if _, err := c.wait(cl, "web", api.Scan{ID: "S"}); err == nil || !strings.Contains(err.Error(), "waiting for scan S") {
		t.Errorf("server that disappeared: %v", err)
	}
}

func TestCredentialRules(t *testing.T) {
	environment(t)
	refused(t, "no server", "whoami")
	refused(t, "must be https", "--server", "http://chark.example.com", "whoami")
	refused(t, "--ref", "scan", ".", "--ref", "x")
	refused(t, "--no-wait", "scan", ".", "--no-wait", "-f", "table")
	refused(t, "nothing to scan", "scan")
	refused(t, "no-such-option", "--no-such-option")

	// The code being scanned must not decide who receives the API key.
	write(t, "chark.yml", "server: https://evil.example\n")
	t.Setenv(apiKeyEnv, "chark_key")
	refused(t, "not sent to a server named only by ./chark.yml", "whoami")
	t.Setenv(apiKeyEnv, "")
	refused(t, "no credentials for https://evil.example", "whoami")

	if err := saveSession("https://evil.example", &session{Token: "x", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	refused(t, "expired", "whoami")
	p, err := credentialsPath()
	if err != nil {
		t.Fatal(err)
	}
	write(t, p, "{")
	refused(t, "credentials.json", "whoami")
}

func TestProjectIsNeeded(t *testing.T) {
	environment(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/me") {
			_ = json.NewEncoder(w).Encode(api.Me{Projects: []api.ProjectRole{{Project: "a"}, {Project: "b"}}})
			return
		}
		_, _ = io.WriteString(w, `{"items":[{"username":"from `+r.URL.Path+`"}]}`)
	}))
	defer srv.Close()
	t.Setenv("CHARK_SERVER", srv.URL)
	t.Setenv(apiKeyEnv, "k")
	refused(t, "no project", "member", "list")
	write(t, "chark.yml", "project: c\n")
	if out := ok(t, "", "member", "list"); !strings.Contains(out, "projects/c/members") {
		t.Errorf("project of chark.yml: %s", out)
	}
	if out := ok(t, "", "-p", "d", "member", "list"); !strings.Contains(out, "projects/d/members") {
		t.Errorf("--project: %s", out)
	}
}

func TestConfigVersionHelp(t *testing.T) {
	environment(t)
	if out := ok(t, "", "config", "validate"); !strings.Contains(out, "defaults") {
		t.Errorf("without a file: %s", out)
	}
	ok(t, "", "config", "init")
	refused(t, "already exists", "config", "init")
	ok(t, "", "config", "init", "--force")
	refused(t, "missing", "config", "init", "missing/chark.yml")
	if out := ok(t, "", "config", "validate"); !strings.Contains(out, "chark.yml") {
		t.Errorf("validate: %s", out)
	}
	write(t, "chark.yml", "server: ftp://x")
	refused(t, "invalid server", "config", "validate")
	write(t, "chark.yml", "scan: {}\nplugins: {java: {}}")
	refused(t, "chark-server.yml", "config", "validate")
	for _, arg := range []string{"version", "--version"} {
		if out := ok(t, "", arg); !strings.HasPrefix(out, "chark ") {
			t.Errorf("%s: %s", arg, out)
		}
	}
	if out := ok(t, "", "--help"); !strings.Contains(out, "git-credential") {
		t.Errorf("help: %s", out)
	}
}

// What a scan could not read is said also without -v; -q asks for the errors only.
func TestWarningsOfAScan(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	t.Setenv("CHARK_PROJECT", "web")
	write(t, "app/package-lock.json", "{")
	const summary, detail = "something could not be read or checked", "parsing package-lock.json"
	for flag, want := range map[string][2]bool{"--log-format=text": {true, false}, "-v": {false, true}, "-q": {}} {
		if code, _, errs := run(t, flag, "scan", "app"); code != ExitOK || strings.Contains(errs, summary) != want[0] || strings.Contains(errs, detail) != want[1] {
			t.Errorf("%s: %d %q", flag, code, errs)
		}
	}
}

func TestSmaller(t *testing.T) {
	dir := t.TempDir()
	if err := errors.Join(os.Mkdir(filepath.Join(dir, "big"), 0o700), os.WriteFile(filepath.Join(dir, "big", "a"), make([]byte, 100), 0o600),
		os.WriteFile(filepath.Join(dir, "b"), make([]byte, 10), 0o600)); err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	for _, c := range []struct {
		ctx     context.Context
		dir     string
		exclude []string
		limit   int64
		want    bool
	}{
		{t.Context(), dir, nil, 110, true}, {t.Context(), dir, nil, 109, false}, {t.Context(), dir, []string{"big"}, 10, true},
		{t.Context(), dir, []string{"big/a"}, 10, true}, {stopped, dir, nil, 1000, false}, {t.Context(), filepath.Join(dir, "none"), nil, 1000, false},
	} {
		if got := smaller(c.ctx, c.dir, c.exclude, c.limit); got != c.want {
			t.Errorf("%v %d: %v", c.exclude, c.limit, got)
		}
	}
}
