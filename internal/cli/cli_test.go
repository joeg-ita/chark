package cli

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/internal/image/imagetest"
	"github.com/joeg-ita/chark/internal/servercli"
	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/pkg/api"
)

const password = "correct horse battery"

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// environment isolates the command from the machine and moves to an empty directory.
func environment(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "xdg"))
	t.Setenv("HOME", filepath.Join(dir, "home")) // macOS does not look at the other
	if p, err := credentialsPath(); err != nil || !strings.HasPrefix(p, dir) {
		t.Fatalf("the credentials are those of the user: %s, %v", p, err)
	}
	for _, v := range []string{"CHARK_CONFIG", "CHARK_SERVER", "CHARK_PROJECT", "CHARK_TARGET", "CHARK_SERVER_CONFIG", apiKeyEnv} {
		t.Setenv(v, "")
	}
	return dir
}

// server starts a real one, with the system-admin root, and sets CHARK_SERVER.
func server(t *testing.T, extra string) *buffer {
	t.Helper()
	dir := environment(t)
	t.Setenv(config.DatabaseURLEnv, pgtest.URL(t))
	file := filepath.Join(dir, "srv", "s.yml")
	if !strings.Contains(extra, "listen:") {
		extra += "listen: 127.0.0.1:0\n"
	}
	write(t, file, "data_dir: "+filepath.Join(dir, "srv", "data")+"\n"+extra)
	log := &buffer{}
	if code := (&servercli.CLI{Stdin: strings.NewReader(password), Stdout: io.Discard, Stderr: log}).Run(context.Background(), []string{"-c", file, "admin", "create", "root"}); code != 0 {
		t.Fatal(log.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		(&servercli.CLI{Stdin: strings.NewReader(""), Stdout: log, Stderr: log}).Run(ctx, []string{"-c", file, "serve"})
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
	listening := regexp.MustCompile(`msg=listening address=(\S+)`)
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
		if m := listening.FindStringSubmatch(log.String()); m != nil {
			t.Setenv("CHARK_SERVER", "http://"+m[1])
			return log
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server did not start:\n%s", log.String())
		}
	}
}

func write(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func runWith(ctx context.Context, stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := (&CLI{Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb}).Run(ctx, args)
	return code, out.String(), errb.String()
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return runWith(context.Background(), "", args...)
}

// ok runs a command that must succeed and returns its output.
func ok(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	code, out, errs := runWith(context.Background(), stdin, args...)
	if code != ExitOK {
		t.Fatalf("chark %v: exit %d: %s", args, code, errs)
	}
	return out
}

// refused runs a command that must fail with a message.
func refused(t *testing.T, msg string, args ...string) {
	t.Helper()
	if code, out, errs := run(t, args...); code != ExitError || !strings.Contains(errs, msg) || out != "" {
		t.Errorf("chark %v: exit %d, %q, %q; want %q", args, code, out, errs, msg)
	}
}

// From an empty server to the reports, first as administrators, then with an API key.
func TestEndToEnd(t *testing.T) {
	log := server(t, "")
	refused(t, "run chark login", "whoami")
	if code, _, errs := runWith(context.Background(), "wrong password", "login", "-u", "root"); code != ExitError || !strings.Contains(errs, "wrong username") {
		t.Errorf("wrong password: %d %s", code, errs)
	}
	ok(t, password+"\n", "login", "-u", "root")
	path, err := credentialsPath()
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("credentials: %v, %v", st, err)
	}
	if out := ok(t, "", "whoami"); !strings.Contains(out, "system-admin") {
		t.Errorf("whoami: %s", out)
	}
	ok(t, password, "user", "create", "ada")
	ok(t, "", "project", "create", "web", "--name", "Web site", "--admin", "ada")
	key := strings.TrimSpace(ok(t, "", "-p", "web", "key", "create", "ci"))
	if !strings.HasPrefix(key, "chark_") {
		t.Fatalf("key = %q", key)
	}
	ok(t, "", "logout")
	refused(t, "no session", "logout")

	t.Setenv(apiKeyEnv, key)
	write(t, "app/requirements.txt", "django==4.2.7\nrequests==2.31.0\n")
	write(t, "app/vendor/requirements.txt", "flask==1.0\n")
	write(t, "app/.git/requirements.txt", "secret==1.0\n")
	write(t, "app/skip/requirements.txt", "old==1.0\n")
	if err := os.Symlink("/etc/passwd", "app/link"); err != nil {
		t.Fatal(err)
	}
	// The project of the key is found by itself.
	out := ok(t, "", "scan", "app", "--exclude", "vendor/**", "--exclude", "skip")
	if !strings.Contains(out, "django") || strings.Contains(out, "flask") || strings.Contains(out, "secret") || strings.Contains(out, "old") {
		t.Errorf("table:\n%s", out)
	}
	var bom struct {
		BomFormat string
		Metadata  struct{ Component struct{ Name string } }
	}
	t.Chdir("app")
	if err := json.Unmarshal([]byte(ok(t, "", "sbom", ".")), &bom); err != nil || bom.BomFormat != "CycloneDX" || bom.Metadata.Component.Name != "app" {
		t.Errorf("sbom: %+v, %v", bom, err)
	}
	write(t, "sshd_config", "Ciphers aes256-ctr\n")
	if out := ok(t, "", "cbom", "."); !strings.Contains(out, `"cryptographic-asset"`) || !strings.Contains(out, "django") || strings.Contains(out, "requests") {
		t.Errorf("cbom: %s", out)
	}
	if out := ok(t, "", "pqc", ".", "--profile", "cnsa2,bsi-tr-02102"); !strings.Contains(out, "bsi-tr-02102: BSI") || strings.Contains(out, "nist-ir8547") {
		t.Errorf("pqc: %s", out)
	}
	refused(t, "unknown profile", "pqc", ".", "--profile", "x")
	refused(t, "--no-wait", "scan", ".", "--no-wait", "--profile", "cnsa2")
	t.Chdir("..")
	code, _, errs := run(t, "-v", "scan", "app/requirements.txt", "-o", "out", "-f", "chark-json=scan.json,spdx-json=sbom.spdx.json", "-f", "cyclonedx-xml=bom.xml")
	if code != ExitOK || strings.Count(errs, "report written") != 3 {
		t.Errorf("reports: %d %s", code, errs)
	}
	for _, f := range []string{"scan.json", "sbom.spdx.json", "bom.xml"} {
		if b, err := os.ReadFile(filepath.Join("out", f)); err != nil || !bytes.Contains(b, []byte("django")) {
			t.Errorf("%s: %v", f, err)
		}
	}
	var sc api.Scan
	if err := json.Unmarshal([]byte(ok(t, "", "--json", "scan", "--no-wait", "app/requirements.txt", "--timeout", "89500ms", "--max-depth", "1")), &sc); err != nil ||
		sc.Options.TimeoutSeconds != 90 || *sc.Options.MaxDepth != 1 {
		t.Errorf("--no-wait: %+v, %v", sc, err)
	}
	if id := strings.TrimSpace(ok(t, "", "scan", "--no-wait", "app")); len(id) != 36 {
		t.Errorf("id = %q", id)
	}
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
		out := ok(t, "", "scans", "show", sc.ID)
		if strings.Contains(out, "succeeded") {
			break
		}
		if strings.Contains(out, "failed") || time.Now().After(deadline) {
			t.Fatalf("the scan did not succeed:\n%s", out)
		}
	}
	if out := ok(t, "", "report", sc.ID, "-f", "cyclonedx-json"); !strings.Contains(out, "pkg:pypi/django@4.2.7") {
		t.Errorf("report: %s", out)
	}
	if out := ok(t, "", "scans", "list", "-n", "2"); strings.Count(out, "\n") != 3 {
		t.Errorf("list: %s", out)
	}
	// Several targets in one project, each with its scans.
	ok(t, "", "scan", "app/vendor", "--target", "libs")
	if out := ok(t, "", "target", "list"); !strings.Contains(out, "app ") || !strings.Contains(out, "requirements ") || !strings.Contains(out, "libs ") {
		t.Errorf("targets: %s", out)
	}
	if out := ok(t, "", "scans", "list", "-t", "libs"); strings.Count(out, "\n") != 2 || !strings.Contains(out, "vendor") {
		t.Errorf("scans of a target: %s", out)
	}
	refused(t, "has no repository", "scan", "--target", "libs")
	refused(t, "no such target", "scan", "--target", "nope")
	refused(t, "does not allow", "scans", "delete", sc.ID)
	refused(t, "already ended", "scans", "cancel", sc.ID)
	refused(t, "does not have a public address", "scan", "https://localhost/x/demo.git", "--ref", "main")
	refused(t, "does not have a public address", "scan", "docker://localhost/shop:1", "--platform", "linux/arm64")
	if out := ok(t, "", "scans", "list", "-n", "1"); !strings.Contains(out, "localhost/shop:1") {
		t.Errorf("scan of an image: %s", out)
	}
	refused(t, "invalid image reference", "scan", "docker://A")
	write(t, "shop.tar", string(imagetest.Docker(t, "shop:1", imagetest.Tar(t, "app/requirements.txt", "flask==3.0.0\n"))))
	if out := ok(t, "", "scan", "shop.tar"); !strings.Contains(out, "flask") {
		t.Errorf("archive of an image: %s", out)
	}
	refused(t, "not found", "report", "nope")
	refused(t, "unknown format", "scan", "app", "-f", "nope")
	refused(t, "no such file", "scan", "missing")
	refused(t, "neither a file", "scan", "/dev/null")
	if strings.Contains(log.String(), key) || strings.Contains(log.String(), password) {
		t.Error("secrets in the log of the server")
	}
}

func TestAdministration(t *testing.T) {
	key := strings.Repeat("0a", 32)
	server(t, "secrets_key_file: "+write(t, filepath.Join(t.TempDir(), "key"), key)+"\n")
	ok(t, password, "login", "-u", "root")
	t.Setenv("CHARK_PROJECT", "web")
	const next = "another long password"

	ok(t, "", "project", "create", "web")
	ok(t, "", "project", "create", "old")
	for _, u := range []string{"ada", "bob"} {
		ok(t, password, "user", "create", u)
	}
	// Each command, and what it writes.
	for _, c := range []struct {
		stdin, want string
		args        []string
	}{
		{"", "vendor", []string{"project", "update", "web", "--name", "Site", "--exclude", "vendor", "--max-depth", "3", "--disable-plugin", "npm"}},
		{"", "server default", []string{"project", "update", "web", "--max-depth", "-1", "--exclude="}},
		{"", "30 days", []string{"project", "update", "web", "--retention-days", "30"}},
		{"", "npm", []string{"project", "show", "web"}},
		{"", "forever", []string{"project", "update", "web", "--retention-days", "0"}},
		{"", "archived", []string{"project", "archive", "old"}},
		{"", "old      old   archived", []string{"project", "list"}},
		{"", "unarchived", []string{"project", "unarchive", "old"}},
		{"", "deleted", []string{"project", "delete", "old", "--yes"}},
		{"", "https://github.com/a/front@main", []string{"target", "create", "front", "--repo", "https://github.com/a/front", "--ref", "main"}},
		{"", "https://github.com/a/front@dev", []string{"target", "update", "front", "--ref", "dev"}},
		{"", "Front end", []string{"target", "update", "front", "--name", "Front end", "--repo="}},
		{"", "never", []string{"target", "show", "front"}},
		{"", "front   Front end", []string{"target", "list"}},
		{"", "deleted", []string{"target", "delete", "front", "--yes"}},
		{"", "ada is now project-admin", []string{"member", "set", "ada", "project-admin"}},
		{"", "project-admin", []string{"member", "list"}},
		{"", "no longer", []string{"member", "remove", "ada"}},
		{"ghp_secret\n", "saved", []string{"git-credential", "set", "GitHub.com"}},
		{"", "github.com", []string{"git-credential", "list"}},
		{"", "removed", []string{"git-credential", "remove", "github.com"}},
		{"", "ada is now auditor", []string{"user", "set-role", "ada", "auditor"}},
		{"", "auditor", []string{"user", "list"}},
		{"", "no administrative role", []string{"user", "set-role", "ada", "none"}},
		{"", "disabled", []string{"user", "disable", "ada"}},
		{"", "enabled", []string{"user", "enable", "ada"}},
		{next, "changed", []string{"user", "reset-password", "bob"}},
		{"", "project.archive", []string{"-p", "", "audit"}},
		{"", "git-credential github.com", []string{"audit", "--limit", "0"}},
		{"", "cyclonedx-json", []string{"plugin", "list"}},
	} {
		if out := ok(t, c.stdin, c.args...); !strings.Contains(out, c.want) || strings.Contains(out, "ghp_secret") {
			t.Errorf("chark %v:\n%s\nwant %q", c.args, out, c.want)
		}
	}
	if out := ok(t, "", "--json", "member", "set", "bob", "viewer"); out != "" {
		t.Errorf("message with --json: %s", out)
	}

	var created api.NewAPIKey
	if err := json.Unmarshal([]byte(ok(t, "", "--json", "key", "create", "ci", "--role", "viewer", "--ttl", "1h")), &created); err != nil || created.Key.Role != "viewer" {
		t.Errorf("key: %+v, %v", created, err)
	}
	rotated := strings.TrimSpace(ok(t, "", "key", "rotate", created.Key.ID, "--grace", "0s"))
	ok(t, "", "key", "revoke", strings.Split(rotated, "_")[1])
	if out := ok(t, "", "key", "list"); strings.Count(out, "revoked") != 2 {
		t.Errorf("keys: %s", out)
	}

	refused(t, "--yes", "project", "delete", "web")
	refused(t, "--yes", "target", "delete", "front")
	refused(t, "nothing to change", "target", "update", "front")
	refused(t, "nothing to change", "project", "update", "web")
	refused(t, "unknown project role", "member", "set", "bob", "king")
	refused(t, "no such user", "member", "remove", "nobody")
	refused(t, "no such project", "project", "show", "missing")

	if code, _, errs := runWith(context.Background(), "wrong\n"+next+"\n", "password"); code != ExitError || !strings.Contains(errs, "current password") {
		t.Errorf("password: %d %s", code, errs)
	}
	ok(t, password+"\n"+next+"\n", "password")
	refused(t, "run chark login", "whoami") // every session was ended
	ok(t, "", "logout")                     // forgets it here too
	ok(t, next, "login", "-u", "root")
}

// Ctrl-C while waiting cancels the scan on the server.
func TestInterrupt(t *testing.T) {
	server(t, "scan: {workers: 1}\ngit: {private_hosts: [127.0.0.1]}\n")
	ok(t, password, "login", "-u", "root")
	t.Setenv("CHARK_PROJECT", "web")
	ok(t, "", "project", "create", "web")
	url, asked := silentServer(t)
	ok(t, "", "target", "create", "slow", "--repo", url)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-asked; cancel() }()
	code, _, errs := runWith(ctx, "", "scan", "--target", "slow")
	if code != ExitError || !strings.Contains(errs, "was canceled") {
		t.Fatalf("%d %s", code, errs)
	}
	id := regexp.MustCompile(`scan (\S+) was`).FindStringSubmatch(errs)[1]
	for deadline := time.Now().Add(20 * time.Second); !strings.Contains(ok(t, "", "scans", "show", id), "canceled"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the scan goes on")
		}
	}
	ok(t, "", "scans", "delete", id)
}

// The trip through the server does not change what is found.
func TestSameResultAsTheEngine(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	write(t, "app/requirements.txt", "django==4.2.7\n")
	write(t, "app/svc/go.mod", "module example.com/svc\n\ngo 1.27\n\nrequire github.com/a/b v1.2.3\n")
	write(t, "app/svc/ui/package-lock.json", `{"name":"ui","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"ui","version":"1.0.0"},"node_modules/left-pad":{"version":"1.3.0"}}}`)
	jar, err := os.Create("app/svc/lib.jar")
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(jar)
	w, err := zw.Create("META-INF/maven/org.acme/lib/pom.properties")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, "groupId=org.acme\nartifactId=lib\nversion=2.0\n"); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(zw.Close(), jar.Close()); err != nil {
		t.Fatal(err)
	}

	cfg, logger := config.Default(), slog.New(slog.DiscardHandler)
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg, app.Selection{}, logger); err != nil {
		t.Fatal(err)
	}
	scan, err := app.NewEngine(reg, cfg, logger).Run(context.Background(), engine.Options{Target: "app"})
	if err != nil {
		t.Fatal(err)
	}
	direct, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	components := func(b []byte) (c []any) {
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		c, _ = doc["components"].([]any)
		return c
	}
	want, got := components(direct), components([]byte(ok(t, "", "-p", "web", "scan", "app", "-f", "chark-json")))
	if len(want) < 4 || !reflect.DeepEqual(got, want) {
		t.Errorf("through the server:\n%v\nthe engine:\n%v", got, want)
	}
}

// The client must not contain the engine: it would be possible to use it without the server.
func TestDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "github.com/joeg-ita/chark/cmd/chark").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range strings.Fields(string(out)) {
		for _, bad := range []string{"chark/internal/app", "chark/internal/engine", "chark/internal/jobs", "chark/internal/server", "chark/internal/store", "chark/plugins/", "jackc/pgx", "open-policy-agent", "go-git", "go-oidc", "x/oauth2", "chark/internal/oidc"} {
			if strings.Contains(p, bad) {
				t.Errorf("cmd/chark depends on %s", p)
			}
		}
	}
}

// Who scans must be able to find the scan again, without the ID in what a program reads.
func TestScanID(t *testing.T) {
	server(t, "")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	t.Setenv("CHARK_PROJECT", "web")
	write(t, "requirements.txt", "django==4.2.7\n")
	said := regexp.MustCompile(`(?m)^scan (\S+) · target app$`)
	code, out, errs := run(t, "scan", "requirements.txt", "-t", "app")
	m := said.FindStringSubmatch(errs)
	if code != ExitOK || m == nil || strings.Contains(out, m[1]) {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	if out := ok(t, "", "report", m[1]); !strings.Contains(out, "django") {
		t.Errorf("report: %q", out)
	}
	code, out, errs = run(t, "sbom", "requirements.txt", "-t", "app")
	if code != ExitOK || !json.Valid([]byte(out)) || !said.MatchString(errs) {
		t.Errorf("sbom: %d %q", code, errs)
	}
	// Also when the report cannot be written: the scan is there.
	if code, _, errs := run(t, "scan", "requirements.txt", "-t", "app", "-f", "table=requirements.txt/report"); code != ExitError || !said.MatchString(errs) {
		t.Errorf("no report: %d %q", code, errs)
	}
	for _, quiet := range [][]string{{"-q"}, {"--log-format", "json"}} {
		if code, _, errs := run(t, append(quiet, "scan", "requirements.txt", "-t", "app")...); code != ExitOK || strings.Contains(errs, "target app") {
			t.Errorf("%v: %d %q", quiet, code, errs)
		}
	}
}
