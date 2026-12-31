package jobs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/internal/gitfetch"
	"github.com/joeg-ita/chark/internal/gitfetch/gittest"
	"github.com/joeg-ita/chark/internal/image"
	"github.com/joeg-ita/chark/internal/image/imagetest"
	"github.com/joeg-ita/chark/internal/metrics"
	"github.com/joeg-ita/chark/internal/policy"
	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/secrets"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/pkg/model"
)

const goMod = "module example.com/demo\n\ngo 1.27\n\nrequire golang.org/x/mod v0.1.0\n"

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

type fixture struct {
	t       *testing.T
	st      store.Store
	project store.Project
	svc     *Service
	log     buffer
}

func setup(t *testing.T, change func(*Config)) *fixture {
	t.Helper()
	t.Parallel()
	f := &fixture{t: t, st: pgtest.Store(t)}
	p, err := f.st.CreateProject(context.Background(), store.Project{Slug: "web", Name: "Web", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	f.project = p
	f.svc = f.service(t.TempDir(), change)
	return f
}

func (f *fixture) service(dir string, change func(*Config)) *Service {
	f.t.Helper()
	cfg := Config{DataDir: dir, MaxUpload: 10 << 20, MaxTotal: 100 << 20, Workers: 2, Queue: 100, Timeout: time.Minute,
		Engine: config.Default(), Git: gitfetch.Config{Enabled: true, MaxSize: 10 << 20}, Registries: image.Config{Enabled: true, MaxSize: 10 << 20},
		Lease: 5 * time.Second, Poll: 20 * time.Millisecond, Sweep: 50 * time.Millisecond, Grace: 10 * time.Second}
	if change != nil {
		change(&cfg)
	}
	s, err := New(f.st, cfg, slog.New(slog.NewTextHandler(&f.log, nil)))
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

// start runs a service and returns the function that stops it and waits.
func (f *fixture) start(s *Service) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	stop = func() { cancel(); <-done }
	f.t.Cleanup(stop)
	return stop
}

func (f *fixture) add(sc store.Scan) store.Scan {
	f.t.Helper()
	sc.ProjectID, sc.CreatedAt, sc.CreatedByKind = f.project.ID, time.Now(), authz.KindUser
	if sc.Name == "" {
		sc.Name = "demo"
	}
	target, _, err := f.st.EnsureTarget(context.Background(), store.Target{ProjectID: f.project.ID, Slug: "demo", Name: "Demo", CreatedAt: time.Now()})
	if err != nil {
		f.t.Fatal(err)
	}
	sc.TargetID = target.ID
	sc, err = f.st.CreateScan(context.Background(), sc, store.Quota{Queue: 100})
	if err != nil {
		f.t.Fatal(err)
	}
	return sc
}

func (f *fixture) upload(kind, target string, content []byte, options string) store.Scan {
	f.t.Helper()
	up, err := f.svc.Receive(bytes.NewReader(content))
	if err != nil {
		f.t.Fatal(err)
	}
	return f.add(store.Scan{Kind: kind, Name: target, Upload: up.Name, SHA256: up.SHA256, Size: up.Size, Options: []byte(options)})
}

func (f *fixture) until(id string, ok func(store.Scan) bool) store.Scan {
	f.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		s, err := f.st.Scan(context.Background(), f.project.ID, id)
		if err != nil {
			f.t.Fatal(err)
		}
		if ok(s) {
			return s
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("still %s (%s)\n%s", s.Status, s.Error, f.log.String())
		}
	}
}

func (f *fixture) finished(id string, want store.Status) store.Scan {
	f.t.Helper()
	s := f.until(id, func(s store.Scan) bool { return s.Status.Finished() })
	if s.Status != want {
		f.t.Fatalf("%s: %s, want %s\n%s", s.Status, s.Error, want, f.log.String())
	}
	return s
}

func (f *fixture) result(id string) *model.Scan {
	f.t.Helper()
	b, err := f.st.ScanResult(context.Background(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	out, err := f.svc.Report(context.Background(), b, nil, pqc.Context{}, "chark-json")
	if err != nil {
		f.t.Fatal(err)
	}
	var s model.Scan
	if err := json.Unmarshal(out, &s); err != nil {
		f.t.Fatal(err)
	}
	return &s
}

// empty checks that no file of the scans is left. An upload is removed just after its scan is
// saved as finished, so that a failure to save can be tried again: it may need a moment.
func (f *fixture) empty() {
	f.t.Helper()
	for _, d := range []string{"uploads", "work"} {
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			es, err := os.ReadDir(filepath.Join(f.svc.DataDir, d))
			if err == nil && len(es) == 0 {
				break
			}
			if err != nil || time.Now().After(deadline) {
				f.t.Errorf("%s: %v, %v", d, es, err)
				break
			}
		}
	}
}

func targz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func purls(s *model.Scan) map[string]string {
	out := map[string]string{}
	for _, c := range s.Components {
		if c.PURL != "" {
			out[c.PURL] = strings.Join(c.Locations, ",")
		}
	}
	return out
}

func TestDirectoryLikeTheEngine(t *testing.T) {
	f := setup(t, nil)
	files := map[string]string{"go.mod": goMod, "web/requirements.txt": "flask==3.0.0\n", "vendor/go.mod": goMod, "old/requirements.txt": "x==1\n"}
	local := filepath.Join(t.TempDir(), "demo")
	for name, content := range files {
		p := filepath.Join(local, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(content), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.st.UpdateProject(context.Background(), f.project.ID, store.ProjectUpdate{Settings: []byte(`{"exclude":["vendor/**"],"disabledPlugins":["npm","gone"]}`)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	sc := f.upload(store.KindDirectory, "demo", targz(t, files), `{"exclude":["old"],"maxDepth":2,"maxFileSize":1000,"timeoutSeconds":30}`)
	f.start(f.svc)
	f.finished(sc.ID, store.Succeeded)
	got := f.result(sc.ID)

	cfg := config.Default()
	cfg.Scan.Exclude = append(cfg.Scan.Exclude, "vendor/**", "old")
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg, app.Selection{}, slog.Default()); err != nil {
		t.Fatal(err)
	}
	want, err := app.NewEngine(reg, cfg, slog.Default()).Run(context.Background(), engine.Options{Target: local})
	if err != nil {
		t.Fatal(err)
	}
	g, w := purls(got), purls(want)
	if len(g) != len(w) || len(g) < 2 {
		t.Errorf("got %v, want %v", g, w)
	}
	for p, loc := range w {
		if g[p] != loc {
			t.Errorf("%s: %q, want %q", p, g[p], loc)
		}
	}
	if m := got.Metadata.Target; m.Name != "demo" || m.Input != "demo" || m.Source != "dir" {
		t.Errorf("target = %+v", m)
	}
	for _, p := range got.Metadata.Plugins {
		if p.Name == "npm" {
			t.Error("a plugin disabled by the project was used")
		}
	}
	f.empty()
}

// A deadline that passes counts without a new scan, and the result does not change.
func TestReadinessToday(t *testing.T) {
	f, ctx := setup(t, nil), context.Background()
	sc := f.upload(store.KindFile, "sshd_config", []byte("HostKey /etc/ssh/ssh_host_rsa_key\nKexAlgorithms ecdh-sha2-nistp256\n"), "{}")
	f.start(f.svc)
	f.finished(sc.ID, store.Succeeded)
	raw, err := f.st.ScanResult(ctx, sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	rules := []policy.Policy{{Name: "p", Rego: "package chark\ndeny contains a.asset if { some a in input.pqc.assets; a.status == \"disallowed\" }"}}
	count := func(svc *Service, raw []byte, disabled ...string) int {
		t.Helper()
		vs, err := svc.Evaluate(ctx, raw, disabled, pqc.Context{}, rules)
		if err != nil {
			t.Fatal(err)
		}
		return len(vs)
	}
	later := *f.svc
	later.now = func() time.Time { return time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC) }
	if now, then := count(f.svc, raw), count(&later, raw); now != 0 || then == 0 {
		t.Errorf("disallowed: %d now, %d in 2036", now, then)
	}
	if n := count(&later, raw, "pqc"); n != 0 {
		t.Errorf("without the plugin the assessment is that of the scan: %d", n)
	}
	if b, err := later.Report(ctx, raw, nil, pqc.Context{}, "pqc"); err != nil || !bytes.Contains(b, []byte("on 2036-01-01")) || !bytes.Contains(b, []byte("eu-pqc-roadmap")) {
		t.Errorf("report: %s, %v", b, err)
	}

	edit := func(change func(*model.Scan)) []byte {
		scan, err := decode(raw)
		if err != nil {
			t.Fatal(err)
		}
		change(scan)
		b, err := encode(scan)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	past := edit(func(s *model.Scan) { s.Metadata.VulnDB = &model.VulnDB{AsOf: &s.Metadata.StartedAt} })
	if n := count(&later, past); n != 0 {
		t.Errorf("a scan of a day of the past: %d", n)
	}
	gone := edit(func(s *model.Scan) { s.PQC.Profiles[0].ID = "gone" })
	if n := count(&later, gone); n != 0 {
		t.Errorf("a profile that is no longer there: %d", n)
	}
	if n := count(&later, edit(func(s *model.Scan) { s.PQC = nil })); n == 0 {
		t.Error("a scan without an assessment gets the default one")
	}
}

func TestFileAndReports(t *testing.T) {
	f := setup(t, nil)
	sc := f.upload(store.KindFile, "go.mod", []byte(goMod), "{}")
	f.start(f.svc)
	f.finished(sc.ID, store.Succeeded)
	got := f.result(sc.ID)
	if _, ok := purls(got)["pkg:golang/golang.org/x/mod@v0.1.0"]; !ok || got.Metadata.Target.Hashes["SHA-256"] != sc.SHA256 {
		t.Errorf("scan = %+v", got)
	}
	raw, err := f.st.ScanResult(context.Background(), sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, format := range []string{"cyclonedx-json", "spdx-json", "table"} {
		b, err := f.svc.Report(ctx, raw, nil, pqc.Context{}, format)
		if err != nil || !bytes.Contains(b, []byte("golang.org/x/mod")) || bytes.Contains(b, []byte(f.svc.DataDir)) {
			t.Errorf("%s: %v\n%s", format, err, b)
		}
	}
	if _, err := f.svc.Report(ctx, raw, nil, pqc.Context{}, "nope"); !errors.Is(err, ErrFormat) {
		t.Errorf("unknown format: %v", err)
	}
	if b, err := f.svc.Report(ctx, raw, nil, pqc.Context{}, "pqc", "cnsa2"); err != nil || !bytes.Contains(b, []byte("cnsa2")) || bytes.Contains(b, []byte("nist-ir8547")) {
		t.Errorf("profile: %s, %v", b, err)
	}
	if _, err := f.svc.Report(ctx, raw, nil, pqc.Context{}, "pqc", "nope"); !errors.Is(err, ErrProfile) {
		t.Errorf("unknown profile: %v", err)
	}
	if _, err := f.svc.Report(ctx, raw, []string{"pqc"}, pqc.Context{}, "table", "cnsa2"); !errors.Is(err, ErrProfile) {
		t.Errorf("profile without the plugin: %v", err)
	}
	if _, err := f.svc.Report(ctx, raw, []string{"pqc"}, pqc.Context{}, "html"); err != nil {
		t.Errorf("without the plugin: %v", err)
	}
	if _, err := f.svc.Report(ctx, raw, []string{"table"}, pqc.Context{}, "table"); !errors.Is(err, ErrFormat) {
		t.Errorf("format of a disabled plugin: %v", err)
	}
	if d, err := f.svc.Diff(raw, raw, nil, [2]pqc.Context{}); err != nil || len(d.Components) != 0 || len(d.Unchecked) == 0 {
		t.Errorf("diff: %+v, %v", d, err)
	}
	if vs, err := f.svc.Evaluate(ctx, raw, nil, pqc.Context{}, []policy.Policy{{Name: "p", Rego: "package chark\ndeny contains input.metadata.target.name if true"}}); err != nil || len(vs) != 1 {
		t.Errorf("policy: %+v, %v", vs, err)
	}
	if _, err := f.svc.Evaluate(ctx, []byte("x"), nil, pqc.Context{}, nil); err == nil {
		t.Error("policy on something that is not a result")
	}
	if _, err := f.svc.Diff(raw, []byte("x"), nil, [2]pqc.Context{}); err == nil {
		t.Error("diff with something that is not a result")
	}
	if _, err := f.svc.Report(ctx, []byte("x"), nil, pqc.Context{}, "table"); err == nil {
		t.Error("damaged result accepted")
	}
}

func TestGit(t *testing.T) {
	r := gittest.New(t, true)
	commit := r.Commit(map[string]string{"go.mod": goMod})
	box, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	f := setup(t, func(c *Config) {
		c.Git.PrivateHosts, c.Git.RootCAs, c.Secrets = []string{"127.0.0.1"}, r.Pool, box
	})
	f.start(f.svc)
	git := func() store.Scan { return f.add(store.Scan{Kind: store.KindGit, GitURL: r.URL, GitRef: "main"}) }

	if s := f.finished(git().ID, store.Failed); !strings.Contains(s.Error, "credentials") {
		t.Errorf("without a credential: %s", s.Error)
	}
	host, err := gitfetch.Host(strings.Split(r.URL, "/")[2])
	if err != nil {
		t.Fatal(err)
	}
	set := func(bound string) {
		if err := f.st.SetGitCredential(context.Background(), store.GitCredential{ProjectID: f.project.ID, Host: host, Username: "git",
			Token: box.Seal(gittest.Token, bound), UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	set(CredentialContext("another project", host))
	if s := f.finished(git().ID, store.Failed); !strings.Contains(s.Error, "decrypted") {
		t.Errorf("credential copied from another project: %s", s.Error)
	}
	set(CredentialContext(f.project.ID, host))
	sc := f.finished(git().ID, store.Succeeded)
	got := f.result(sc.ID)
	if sc.GitCommit != commit || got.Metadata.Target.Input != r.URL || len(purls(got)) < 1 {
		t.Errorf("scan %+v\n%+v", sc, got.Metadata.Target)
	}
	if strings.Contains(f.log.String(), gittest.Token) {
		t.Error("the token is in the log")
	}
	f.empty()

	f.svc.Secrets = nil
	if s := f.finished(git().ID, store.Failed); !strings.Contains(s.Error, "secrets_key_file") {
		t.Errorf("without the key: %s", s.Error)
	}
}

// files of an image with a package of Debian and one of the application.
var files = []string{"etc/os-release", "ID=debian\nVERSION_ID=12\n", "var/lib/dpkg/status", "Package: tar\nStatus: install ok installed\nVersion: 1.34\n",
	"app/old/go.mod", goMod}

func TestImage(t *testing.T) {
	r := imagetest.New(t)
	r.Auth = "bearer"
	base := imagetest.Gzip(t, imagetest.Tar(t, files...))
	amd := r.Blobs.Image(t, "amd64", base, imagetest.Tar(t, "app/.wh.old", "", "app/requirements.txt", "flask==3.0.0\n"))
	arm := r.Blobs.Image(t, "arm64", base)
	r.Tags["acme/shop:1.2"] = r.Blobs.Index(t, "linux/amd64", string(amd), "linux/arm64", string(arm))
	ref := r.Host + "/acme/shop:1.2"
	box, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	f := setup(t, func(c *Config) {
		c.Registries.PrivateHosts, c.Registries.RootCAs, c.Secrets = []string{"127.0.0.1"}, r.Pool, box
	})
	f.start(f.svc)
	scan := func(options string) store.Scan {
		return f.add(store.Scan{Kind: store.KindImage, Name: "shop:1.2", ImageRef: ref, Options: []byte(options)})
	}
	if s := f.finished(scan("{}").ID, store.Failed); !strings.Contains(s.Error, "credentials") {
		t.Errorf("without a credential: %s", s.Error)
	}
	if err := f.st.SetGitCredential(context.Background(), store.GitCredential{ProjectID: f.project.ID, Host: r.Host, Username: "ada",
		Token: box.Seal(imagetest.Token, CredentialContext(f.project.ID, r.Host)), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	sc := f.finished(scan("{}").ID, store.Succeeded)
	got := f.result(sc.ID)
	root, found := got.Component(got.Metadata.Target.Root), purls(got)
	if sc.ImageDigest != imagetest.Digest(amd) || got.Metadata.Target.Input != ref || got.Metadata.Target.Source != "image" || root.Type != model.TypeContainer || root.Name != "shop:1.2" {
		t.Errorf("scan %+v\n%+v\n%+v", sc, got.Metadata.Target, root)
	}
	if found["pkg:deb/debian/tar@1.34?distro=debian-12"] != "var/lib/dpkg/status" || found["pkg:pypi/flask@3.0.0"] != "app/requirements.txt" || found["pkg:golang/golang.org/x/mod@v0.1.0"] != "" {
		t.Errorf("components %v", found)
	}
	b, err := f.st.ScanResult(context.Background(), sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	for format, want := range map[string]string{"cyclonedx-json": `"type": "container"`, "spdx-json": `"primaryPackagePurpose": "CONTAINER"`} {
		if out, err := f.svc.Report(context.Background(), b, nil, pqc.Context{}, format); err != nil || !strings.Contains(string(out), want) {
			t.Errorf("%s: %v\n%.600s", format, err, out)
		}
	}
	other := f.finished(scan(`{"platform":"linux/arm64"}`).ID, store.Succeeded)
	if found := purls(f.result(other.ID)); other.ImageDigest != imagetest.Digest(arm) || found["pkg:pypi/flask@3.0.0"] != "" || found["pkg:golang/golang.org/x/mod@v0.1.0"] == "" {
		t.Errorf("another platform: %s %v", other.ImageDigest, found)
	}
	if s := f.finished(scan(`{"platform":"linux/s390x"}`).ID, store.Failed); !strings.Contains(s.Error, "linux/arm64") {
		t.Errorf("missing platform: %s", s.Error)
	}
	if strings.Contains(f.log.String(), imagetest.Token) {
		t.Error("the token is in the log")
	}
	f.empty()
}

func TestImageArchive(t *testing.T) {
	f := setup(t, nil)
	f.start(f.svc)
	archive := imagetest.Docker(t, "acme/shop:1.2", imagetest.Tar(t, files...))
	sc := f.upload(store.KindFile, "shop.tar.gz", imagetest.Gzip(t, archive), "{}")
	got := f.result(f.finished(sc.ID, store.Succeeded).ID)
	if found := purls(got); found["pkg:deb/debian/tar@1.34?distro=debian-12"] == "" || got.Metadata.Target.Source != "image" || got.Metadata.Target.Hashes["SHA-256"] != sc.SHA256 ||
		got.Component(got.Metadata.Target.Root).Properties["image.reference"] != "docker.io/acme/shop:1.2" {
		t.Errorf("%v %+v", found, got.Metadata.Target)
	}
	broken := imagetest.Tar(t, "a", "{}", "manifest.json", `[{"Config":"a","Layers":["b"]}]`)
	if s := f.finished(f.upload(store.KindFile, "x.tar", broken, "{}").ID, store.Failed); !strings.Contains(s.Error, "invalid image") {
		t.Errorf("broken image: %s", s.Error)
	}
	f.empty()
}

func TestFailures(t *testing.T) {
	f := setup(t, func(c *Config) { c.Engine.Scan.MaxTotalBytes = 1000 })
	f.start(f.svc)
	for name, c := range map[string]struct {
		scan store.Scan
		msg  string
	}{
		"bomb":            {f.upload(store.KindDirectory, "d", targz(t, map[string]string{"zeros": strings.Repeat("0", 5000)}), "{}"), "size limit"},
		"parent":          {f.upload(store.KindDirectory, "d", targz(t, map[string]string{"../x": "x"}), "{}"), "unsafe"},
		"not an archive":  {f.upload(store.KindDirectory, "d", []byte("this is not an archive"), "{}"), "tar.gz"},
		"missing file":    {f.add(store.Scan{Kind: store.KindFile, Upload: "gone"}), "no longer there"},
		"missing archive": {f.add(store.Scan{Kind: store.KindDirectory, Upload: "gone"}), "no longer there"},
		"private address": {f.add(store.Scan{Kind: store.KindGit, GitURL: "https://localhost:1/x"}), "public address"},
		"invalid options": {f.add(store.Scan{Kind: store.KindFile, Upload: "x", Options: []byte(`{"maxDepth":"x"}`)}), "maxDepth"},
	} {
		if s := f.finished(c.scan.ID, store.Failed); !strings.Contains(s.Error, c.msg) || strings.Contains(s.Error, f.svc.DataDir) {
			t.Errorf("%s: %q, want %q", name, s.Error, c.msg)
		}
	}
	f.empty()
}

// hanging configures a git server that never answers, and returns a function that queues a
// scan of it. started receives a value for each request.
func hanging(t *testing.T) (change func(*Config), add func(f *fixture, options string) store.Scan, started chan struct{}) {
	started = make(chan struct{}, 100)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	change = func(c *Config) { c.Git.PrivateHosts, c.Git.RootCAs = []string{"127.0.0.1"}, pool }
	add = func(f *fixture, options string) store.Scan {
		return f.add(store.Scan{Kind: store.KindGit, GitURL: srv.URL + "/x", Options: []byte(options)})
	}
	return change, add, started
}

func TestCancelAndTimeout(t *testing.T) {
	change, add, started := hanging(t)
	f := setup(t, change)
	f.start(f.svc)
	sc := add(f, "{}")
	<-started
	if _, err := f.st.CancelScan(context.Background(), f.project.ID, sc.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.finished(sc.ID, store.Canceled)
	if s := f.finished(add(f, `{"timeoutSeconds":1}`).ID, store.Failed); !strings.Contains(s.Error, "too long") {
		t.Errorf("timeout: %q", s.Error)
	}
	f.empty()
}

func TestStopPutsBackInTheQueue(t *testing.T) {
	change, add, started := hanging(t)
	f := setup(t, func(c *Config) { change(c); c.Grace = 50 * time.Millisecond })
	stop := f.start(f.svc)
	sc := add(f, "{}")
	<-started
	stop()
	if s := f.until(sc.ID, func(store.Scan) bool { return true }); s.Status != store.Queued || s.Attempts != 0 {
		t.Errorf("after the stop: %+v", s)
	}
	f.empty()
}

func TestGraceLetsScansFinish(t *testing.T) {
	r := gittest.New(t, false)
	r.Commit(map[string]string{"go.mod": goMod})
	target, err := url.Parse(strings.TrimSuffix(r.URL, "/demo.git"))
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: r.Pool}}
	arrived, release := make(chan struct{}, 10), make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		arrived <- struct{}{}
		<-release
		proxy.ServeHTTP(w, q)
	}))
	t.Cleanup(srv.Close)
	f := setup(t, func(c *Config) { c.Git.PrivateHosts, c.Git.RootCAs = []string{"127.0.0.1"}, r.Pool })
	stop := f.start(f.svc)
	sc := f.add(store.Scan{Kind: store.KindGit, GitURL: srv.URL + "/demo.git"})
	<-arrived
	time.AfterFunc(100*time.Millisecond, func() { close(release) })
	stop()
	f.finished(sc.ID, store.Succeeded)
}

// A worker that loses the lease does not touch the scan any more.
func TestLostLease(t *testing.T) {
	change, add, started := hanging(t)
	f := setup(t, func(c *Config) { change(c); c.Workers = 1; c.Sweep, c.Grace = time.Hour, 50*time.Millisecond })
	f.start(f.svc)
	sc := add(f, "{}")
	<-started
	ctx := context.Background()
	if n, err := f.st.ExpireScans(ctx, time.Now().Add(time.Hour)); n != 1 || err != nil {
		t.Fatalf("%d, %v", n, err)
	}
	<-started // taken again, with another lease
	if s := f.until(sc.ID, func(s store.Scan) bool { return s.Status == store.Running }); s.Attempts != 2 {
		t.Errorf("%+v", s)
	}
	if !strings.Contains(f.log.String(), "taken from this worker") {
		t.Errorf("log:\n%s", f.log.String())
	}
}

// Another server takes the scans of one that died, and removes its files.
func TestDeadServer(t *testing.T) {
	f := setup(t, nil)
	ctx := context.Background()
	sc := f.upload(store.KindFile, "go.mod", []byte(goMod), "{}")
	past := time.Now().Add(-time.Hour)
	if _, err := f.st.ClaimScan(ctx, "dead", past, past, 0); err != nil {
		t.Fatal(err)
	}
	old, recent := filepath.Join(f.svc.uploads(), "old"), filepath.Join(f.svc.uploads(), "recent")
	if err := errors.Join(os.MkdirAll(filepath.Join(f.svc.work(), "dead", "tree"), 0o700), os.WriteFile(old, nil, 0o600),
		os.WriteFile(recent, nil, 0o600), os.Chtimes(old, past, past.Add(-time.Minute)),
		os.Chtimes(filepath.Join(f.svc.uploads(), sc.Upload), past, past.Add(-time.Minute))); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.sweep(ctx); err != nil { // the scan goes back in the queue, with its upload
		t.Fatal(err)
	}
	for p, want := range map[string]bool{old: false, recent: true, filepath.Join(f.svc.work(), "dead"): false, filepath.Join(f.svc.uploads(), sc.Upload): true} {
		if _, err := os.Stat(p); (err == nil) != want {
			t.Errorf("%s: %v", p, err)
		}
	}
	f.start(f.svc)
	if s := f.finished(sc.ID, store.Succeeded); s.Attempts != 2 {
		t.Errorf("%+v", s)
	}
}

func TestTwoServers(t *testing.T) {
	f := setup(t, nil)
	other := f.service(f.svc.DataDir, nil)
	var ids []string
	for range 12 {
		ids = append(ids, f.upload(store.KindFile, "go.mod", []byte(goMod), "{}").ID)
	}
	f.start(f.svc)
	f.start(other)
	for _, id := range ids {
		if s := f.finished(id, store.Succeeded); s.Attempts != 1 {
			t.Errorf("%+v", s)
		}
	}
	f.empty()
}

func TestReceive(t *testing.T) {
	f := setup(t, func(c *Config) { c.MaxUpload, c.MaxTotal = 10, 15 })
	up, err := f.svc.Receive(strings.NewReader("0123456789"))
	if err != nil || up.Size != 10 || up.SHA256 != "84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882" {
		t.Errorf("upload: %+v, %v", up, err)
	}
	if _, err := f.svc.Receive(strings.NewReader("0123456789x")); !errors.Is(err, ErrUploadTooLarge) {
		t.Errorf("too large: %v", err)
	}
	broken := io.MultiReader(strings.NewReader("abc"), iotest.ErrReader(io.ErrUnexpectedEOF))
	if _, err := f.svc.Receive(broken); !errors.Is(err, ErrInterrupted) {
		t.Errorf("interrupted: %v", err)
	}
	if _, err := f.svc.Receive(strings.NewReader("0123456")); err != nil {
		t.Errorf("second upload: %v", err)
	}
	if _, err := f.svc.Receive(strings.NewReader("x")); !errors.Is(err, ErrStorageFull) {
		t.Errorf("full: %v", err)
	}
	if es, err := os.ReadDir(f.svc.uploads()); len(es) != 2 || err != nil {
		t.Errorf("refused uploads were left: %v, %v", es, err)
	}
	f.svc.Discard("")
	f.svc.Discard("missing")
}

func TestFromServer(t *testing.T) {
	c := config.DefaultServer()
	got, err := FromServer(c)
	if err != nil || got.Secrets != nil || got.MaxUpload != 2<<30 || got.Workers != 2 || !got.Git.Enabled || !got.Registries.Enabled || got.Registries.MaxSize != 2<<30 {
		t.Errorf("%+v, %v", got, err)
	}
	if got.MaxMemory != 2<<30 || got.Quota() != (store.Quota{Queue: 100, ProjectQueue: 50, ProjectBytes: 10 << 30}) || got.ProjectWorkers != 0 {
		t.Errorf("limits: %+v", got)
	}
	c.SecretsKeyFile = filepath.Join(t.TempDir(), "key")
	if !got.NotifyBy.Enabled || got.Send <= 0 {
		t.Errorf("webhooks: %+v every %s", got.NotifyBy, got.Send)
	}
	if !got.Recheck || got.Settle < time.Minute {
		t.Errorf("recheck: %v after %s", got.Recheck, got.Settle)
	}
	if _, err := FromServer(c); err == nil {
		t.Error("missing key accepted")
	}
	if err := os.WriteFile(c.SecretsKeyFile, []byte(strings.Repeat("ab", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := FromServer(c); err != nil || got.Secrets == nil {
		t.Errorf("with a key: %v", err)
	}
	notDir := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(nil, Config{DataDir: notDir}, slog.Default()); err == nil {
		t.Error("a file accepted as data_dir")
	}
	if m := message(errors.New(strings.Repeat("é\x00", 2000))); len([]rune(m)) != 1001 || strings.Contains(m, "\x00") {
		t.Errorf("message of %d runes", len([]rune(m)))
	}
}

func TestRetentionAndMetrics(t *testing.T) {
	m := metrics.New(func(context.Context) (int, error) { return 0, nil })
	f := setup(t, func(c *Config) { c.Metrics = m })
	ctx := context.Background()
	stop := f.start(f.svc)
	f.finished(f.upload(store.KindFile, "go.mod", []byte(goMod), "{}").ID, store.Succeeded)
	stop()
	if _, err := f.st.UpdateProject(ctx, f.project.ID, store.ProjectUpdate{Settings: []byte(`{"retentionDays":1}`)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	later := f.service(t.TempDir(), func(c *Config) { c.Metrics = m })
	later.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	if err := later.expire(ctx); err != nil {
		t.Fatal(err)
	}
	if left, err := f.st.ListScans(ctx, f.project.ID, "", 0, 10); err != nil || len(left) != 0 {
		t.Errorf("left: %v, %v", left, err)
	}
	if ev, err := f.st.ListAudit(ctx, f.project.ID, 0, 10); err != nil || len(ev) != 1 || ev[0].Action != "scan.expire" || ev[0].Details["scans"] != "1" {
		t.Errorf("audit: %+v, %v", ev, err)
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	for _, l := range []string{`chark_scans_total{kind="file",status="succeeded"} 1`, "chark_scans_running 0", "chark_scans_expired_total 1"} {
		if !strings.Contains(w.Body.String(), l) {
			t.Errorf("no %q in:\n%s", l, w.Body)
		}
	}
}

// What the project declares counts at once, also for a scan already made, and is not in the result.
func TestDeclared(t *testing.T) {
	f, ctx := setup(t, nil), context.Background()
	sc := f.upload(store.KindDirectory, "app", targz(t, map[string]string{"cache/a.py": "import hashlib\nhashlib.md5(b'x')\n"}), "{}")
	f.start(f.svc)
	sc = f.finished(sc.ID, store.Succeeded)
	raw, err := f.st.ScanResult(ctx, sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	set := func(data string) {
		t.Helper()
		if err := f.st.SetCryptoContext(ctx, store.CryptoContext{ProjectID: f.project.ID, Name: "main", Data: []byte(data), UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	rules := []policy.Policy{{Name: "p", Rego: "package chark\ndeny contains a.status if { some a in input.pqc.assets; a.quantum == \"weak\"; not a.harmless }"}}
	violations := func(raw []byte) int {
		t.Helper()
		c, err := f.svc.Declared(ctx, f.project.ID, sc.Target)
		if err != nil {
			t.Fatal(err)
		}
		vs, err := f.svc.Evaluate(ctx, raw, nil, c, rules)
		if err != nil {
			t.Fatal(err)
		}
		return len(vs)
	}
	if n := violations(raw); n != 1 {
		t.Fatalf("%d violations", n)
	}
	set(`{"statements":[{"asset":"MD5","target":"` + sc.Target + `","paths":["cache/**"],"purpose":"identifier","reason":"x","expires":"9999-12-31"}]}`)
	if n := violations(raw); n != 0 {
		t.Errorf("declared, but %d violations", n)
	}
	// The assessment of the scan stays if the server lost its profile: nothing is hidden, and it is said.
	scan, err := decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	scan.PQC.Profiles[0].ID = "gone"
	old, err := encode(scan)
	if err != nil {
		t.Fatal(err)
	}
	if n := violations(old); n != 1 {
		t.Errorf("without the profile: %d violations", n)
	}
	c, _ := f.svc.Declared(ctx, f.project.ID, sc.Target)
	if b, err := f.svc.Report(ctx, old, nil, c, "chark-json"); err != nil || !bytes.Contains(b, []byte("declares about its cryptography does not count")) {
		t.Errorf("no warning: %v", err)
	}
	set(`{"statements":1}`)
	if _, err := f.svc.Declared(ctx, f.project.ID, sc.Target); err == nil {
		t.Error("a damaged document is ignored")
	}
}
