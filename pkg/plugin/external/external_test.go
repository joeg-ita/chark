package external_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"testing/iotest"
	"time"

	goplugin "github.com/hashicorp/go-plugin"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/external"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

var ctx = context.Background()

// remote returns a plugin as the server sees it when it is in another process: everything goes
// through the protocol, only the process is the same.
func remote(t testing.TB, f plugin.Factory, cfg map[string]any) (plugin.Plugin, error) {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	c, _ := goplugin.TestPluginGRPCConn(t, false, map[string]goplugin.Plugin{"chark": &external.Plugin{Factory: f, Logger: log}})
	t.Cleanup(func() { _ = c.Close() }) // it stops the server too
	cl, err := external.Dispense(c)
	if err != nil {
		t.Fatal(err)
	}
	return cl.Configure(ctx, cfg, func() {})
}

func must(t testing.TB, p plugin.Plugin) plugin.Plugin {
	t.Helper()
	r, err := remote(t, func(map[string]any, *slog.Logger) (plugin.Plugin, error) { return p, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The criterion of the milestone: a plugin gives the same result compiled and external. It is
// checked with all of those of chark.
func TestSameAsCompiled(t *testing.T) {
	dir := t.TempDir()
	exe, err := os.ReadFile("/proc/self/exe") // a Go binary with cryptography
	if err != nil {
		t.Skip("needs /proc")
	}
	jar := plugintest.Zip(map[string][]byte{"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": []byte("groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n")})
	for name, b := range map[string][]byte{
		"app.war":                             plugintest.Zip(map[string][]byte{"WEB-INF/lib/log4j-core-2.14.1.jar": jar, "WEB-INF/web.xml": []byte("<web-app/>")}),
		"bin/app":                             exe,
		"package-lock.json":                   []byte(`{"name":"x","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"x","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.15"}}}`),
		"requirements.txt":                    []byte("Django==3.2.0\ncryptography==41.0.0\n"),
		"go.mod":                              []byte("module x\n\ngo 1.21\n\nrequire golang.org/x/crypto v0.17.0\n"),
		"nginx.conf":                          []byte("server { ssl_protocols TLSv1 TLSv1.2; ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256; }\n"),
		"lib/python/a-1.0.dist-info/METADATA": []byte("Metadata-Version: 2.1\nName: a\nVersion: 1.0\n"),
	} {
		p := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, b, 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	log := slog.New(slog.DiscardHandler)
	cfg := config.Default()
	compiled := app.NewPlugins()
	if err := app.Activate(compiled, cfg, app.Selection{}, log); err != nil {
		t.Fatal(err)
	}
	ext := plugin.NewRegistry()
	for _, n := range compiled.Active() {
		p, _ := compiled.Get(n)
		r := must(t, p)
		if !slices.Equal(plugin.Kinds(r), plugin.Kinds(p)) || plugin.IsOffline(r) != plugin.IsOffline(p) {
			t.Errorf("%s: kinds %v, want %v", n, plugin.Kinds(r), plugin.Kinds(p))
		}
		if err := errors.Join(ext.Register(n, func(map[string]any, *slog.Logger) (plugin.Plugin, error) { return r, nil }, plugin.Info{}), ext.Activate(n, nil, log)); err != nil {
			t.Fatal(err)
		}
	}
	scan := func(reg *plugin.Registry) *model.Scan {
		t.Helper()
		s, err := app.NewEngine(reg, cfg, log).Run(ctx, engine.Options{Target: dir, TempDir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		s.Metadata.StartedAt, s.Metadata.Duration = time.Time{}, 0
		return s
	}
	a, b := scan(compiled), scan(ext)
	if len(a.Components) < 10 || len(a.CryptoAssets) < 5 || a.PQC == nil {
		t.Fatalf("the sample is too poor: %d components, %d assets", len(a.Components), len(a.CryptoAssets))
	}
	want, _ := json.MarshalIndent(a, "", " ")
	got, _ := json.MarshalIndent(b, "", " ")
	if !bytes.Equal(want, got) {
		x, y := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
		for i := range min(len(x), len(y)) {
			if x[i] != y[i] {
				t.Fatalf("line %d of %d/%d: external %s, compiled %s", i, len(y), len(x), y[i], x[i])
			}
		}
		t.Fatalf("%d lines, want %d", len(y), len(x))
	}
	// The reports too.
	s := testutil.AddVulnerabilities(testutil.AddCrypto(testutil.SampleScan()))
	s.PQC = pqc.Assess(s, pqc.Builtin())
	for i, r := range plugin.Of[plugin.Reporter](compiled) {
		for _, f := range r.Formats() {
			var x, y bytes.Buffer
			err1, err2 := r.Write(ctx, s, f, &x), plugin.Of[plugin.Reporter](ext)[i].Write(ctx, s, f, &y)
			if f == "cyclonedx-json" || f == "cyclonedx-xml" || f == "cbom-json" || f == "cbom-xml" || strings.HasPrefix(f, "spdx") || strings.HasPrefix(f, "openvex") {
				if err1 != nil || err2 != nil || x.Len() == 0 || max(x.Len()-y.Len(), y.Len()-x.Len()) > 16 {
					t.Errorf("%s: %d and %d bytes, %v, %v", f, x.Len(), y.Len(), err1, err2) // they have the time or a new identifier
				}
				continue
			}
			if err1 != nil || err2 != nil || !bytes.Equal(x.Bytes(), y.Bytes()) {
				t.Errorf("%s is not the same: %v, %v", f, err1, err2)
			}
		}
	}
}

type base struct{}

func (base) Name() string { return "p" }

type cataloger struct {
	base
	fn func(plugin.Input) (*model.Partial, error)
}

func (cataloger) Match(f plugin.FileInfo) bool {
	if f.Path == "panic" {
		panic("match")
	}
	return f.Path == "dir/f"
}
func (c cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	return c.fn(in)
}

type input struct {
	data    []byte
	openErr error
	archive fs.FS
}

func (i input) File() plugin.FileInfo {
	return plugin.FileInfo{Path: "dir/f", Location: "x!/dir/f", Size: int64(len(i.data)), Mode: 0o640, Header: []byte("h"), Depth: 1}
}
func (i input) Tree() fs.FS {
	return fstest.MapFS{"dir/f": {Data: i.data, Mode: 0o640}, "dir/other": {Data: []byte("other")}, "bad": {Data: nil}}
}
func (i input) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(i.data)), i.openErr
}
func (i input) ReaderAt() (io.ReaderAt, int64, error) {
	return bytes.NewReader(i.data), int64(len(i.data)), i.openErr
}
func (i input) Archive() (fs.FS, error) {
	if i.archive == nil {
		return nil, plugin.ErrNotArchive
	}
	return i.archive, nil
}

func TestInput(t *testing.T) {
	in := input{data: bytes.Repeat([]byte("0123456789abcdef!"), 200_000), archive: fstest.MapFS{"in/side": {Data: []byte("side")}}} // more than a chunk
	var kept plugin.Input
	c := must(t, cataloger{fn: func(r plugin.Input) (*model.Partial, error) {
		kept = r
		if f := r.File(); f.Location != "x!/dir/f" || f.Size != int64(len(in.data)) || f.Mode != 0o640 || string(f.Header) != "h" || f.Depth != 1 {
			t.Errorf("file: %+v", f)
		}
		if b, err := plugin.ReadAll(r, 1<<30); err != nil || !bytes.Equal(b, in.data) {
			t.Errorf("content: %d bytes, %v", len(b), err)
		}
		ra, size, err := r.ReaderAt()
		if err != nil || size != int64(len(in.data)) {
			t.Fatalf("%d, %v", size, err)
		}
		for _, x := range [][2]int64{{0, 10}, {256<<10 - 3, 7}, {1000, 600 << 10}, {5, 5}, {size - 2, 2}, {size - 2, 5}, {size, 1}} {
			p := make([]byte, x[1])
			n, err := ra.ReadAt(p, x[0])
			want := in.data[x[0]:min(size, x[0]+x[1])]
			if !bytes.Equal(p[:n], want) || (err == io.EOF) != (int64(len(want)) < x[1]) {
				t.Errorf("at %v: %d bytes, %v", x, n, err)
			}
		}
		if _, err := ra.ReadAt(make([]byte, 1), -1); err == nil {
			t.Error("negative offset accepted")
		}
		if b, err := fs.ReadFile(r.Tree(), "dir/other"); err != nil || string(b) != "other" {
			t.Errorf("near file: %q, %v", b, err)
		}
		if _, err := r.Tree().Open("missing"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("missing: %v", err)
		}
		a, err := r.Archive()
		if err != nil {
			t.Fatal(err)
		}
		if err := fstest.TestFS(a, "in/side"); err != nil {
			t.Errorf("archive: %v", err)
		}
		return &model.Partial{Components: []*model.Component{{Name: "found"}}, Relationships: []model.Relationship{{From: "a"}}}, nil
	}}).(plugin.Cataloger)
	if !c.Match(in.File()) || c.Match(plugin.FileInfo{Path: "x"}) {
		t.Error("match")
	}
	p, err := c.Catalog(ctx, in)
	if err != nil || len(p.Components) != 1 || p.Components[0].Name != "found" || len(p.Relationships) != 1 {
		t.Errorf("%+v, %v", p, err)
	}
	if _, err := fs.ReadFile(kept.Tree(), "dir/other"); err == nil {
		t.Error("the files can be read after the end of the call")
	}
	if c := must(t, cataloger{fn: func(r plugin.Input) (*model.Partial, error) { _, err := r.Archive(); return nil, err }}).(plugin.Cataloger); true {
		if _, err := c.Catalog(ctx, input{}); !errors.Is(err, plugin.ErrNotArchive) {
			t.Errorf("not an archive: %v", err)
		}
	}
}

func TestErrors(t *testing.T) {
	broken := errors.New("disk on fire")
	for _, c := range []struct {
		name string
		fn   func(plugin.Input) (*model.Partial, error)
		in   input
		want error
		text string
	}{
		{"nothing", func(plugin.Input) (*model.Partial, error) { return nil, nil }, input{}, nil, ""},
		{"permanent", func(plugin.Input) (*model.Partial, error) { return nil, plugin.Permanent(errors.New("no")) }, input{}, plugin.ErrPermanent, "no"},
		{"canceled", func(plugin.Input) (*model.Partial, error) { return nil, context.Canceled }, input{}, context.Canceled, ""},
		{"too late", func(plugin.Input) (*model.Partial, error) { return nil, context.DeadlineExceeded }, input{}, context.DeadlineExceeded, ""},
		{"panic", func(plugin.Input) (*model.Partial, error) { panic("oops") }, input{}, nil, "panic: oops"},
		{"of the server, reading", func(in plugin.Input) (*model.Partial, error) { _, err := plugin.ReadAll(in, 10); return nil, err }, input{openErr: broken}, nil, "disk on fire"},
		{"of the server, at", func(in plugin.Input) (*model.Partial, error) { _, _, err := in.ReaderAt(); return nil, err }, input{openErr: broken}, nil, "disk on fire"},
	} {
		p, err := must(t, cataloger{fn: c.fn}).(plugin.Cataloger).Catalog(ctx, c.in)
		if p != nil || (err == nil) != (c.want == nil && c.text == "") || c.want != nil && !errors.Is(err, c.want) || err != nil && !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: %+v, %v", c.name, p, err)
		}
	}
	for name, c := range map[string]struct {
		f    plugin.Factory
		cfg  map[string]any
		want string
	}{
		"factory": {func(map[string]any, *slog.Logger) (plugin.Plugin, error) { return nil, broken }, nil, "disk on fire"},
		"panic":   {func(map[string]any, *slog.Logger) (plugin.Plugin, error) { panic("factory") }, nil, "panic: factory"},
		"no kind": {func(map[string]any, *slog.Logger) (plugin.Plugin, error) { return base{}, nil }, nil, "cannot have the kinds"},
		"wrong value": {func(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
			return base{}, plugin.DecodeConfig(cfg, &struct{ N int }{})
		}, map[string]any{"n": "x"}, "invalid configuration"},
	} {
		if p, err := remote(t, c.f, c.cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, %v", name, p, err)
		}
	}
}

// The numbers and the nested values of the configuration arrive as they were.
func TestConfig(t *testing.T) {
	var got struct {
		N      int
		Big    int64
		Groups map[string][]string
	}
	if _, err := remote(t, func(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
		return cataloger{}, plugin.DecodeConfig(cfg, &got)
	}, map[string]any{"n": 5, "big": 1 << 40, "groups": map[string]any{"a": []any{"b"}}}); err != nil {
		t.Fatal(err)
	}
	if got.N != 5 || got.Big != 1<<40 || got.Groups["a"][0] != "b" {
		t.Errorf("%+v", got)
	}
}

// A plugin that no longer answers is reported once, not taken for one that finds nothing.
func TestStopped(t *testing.T) {
	c := must(t, cataloger{fn: func(plugin.Input) (*model.Partial, error) { return nil, nil }}).(plugin.Cataloger)
	if !c.Match(plugin.FileInfo{Path: "panic"}) {
		t.Fatal("the failure is hidden")
	}
	if _, err := c.Catalog(ctx, input{}); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("%v", err)
	}
	if c.Match(plugin.FileInfo{Path: "dir/f"}) {
		t.Error("repeated for every file")
	}
}

type analyzer struct {
	base
	fn func(*model.Scan) error
}

func (analyzer) Requires() []string                               { return []string{"a"} }
func (analyzer) Provides() []string                               { return []string{"b"} }
func (a analyzer) Analyze(_ context.Context, s *model.Scan) error { return a.fn(s) }

func TestAnalyzer(t *testing.T) {
	s := testutil.SampleScan()
	id := s.Components[0].ID
	if s.Component(id) == nil {
		t.Fatal("no component")
	}
	a := must(t, analyzer{fn: func(s *model.Scan) error { s.Components[0].Version = "changed"; s.Warn("p", "", "w"); return nil }}).(plugin.Analyzer)
	if a.Requires()[0] != "a" || a.Provides()[0] != "b" {
		t.Error("capabilities")
	}
	if err := a.Analyze(ctx, s); err != nil {
		t.Fatal(err)
	}
	if c := s.Component(id); c != s.Components[0] || c.Version != "changed" || len(s.Metadata.Warnings) != 1 {
		t.Errorf("%+v", c)
	}
	n := len(s.Components)
	a = must(t, analyzer{fn: func(s *model.Scan) error { s.Components = nil; return errors.New("halfway") }}).(plugin.Analyzer)
	if err := a.Analyze(ctx, s); err == nil || len(s.Components) != n {
		t.Errorf("a failure changed the scan: %v", err)
	}
}

type source struct {
	base
	closed *bool
}

func (source) Detect(target string) (int, bool) { return 7, target == "good" }
func (s source) Open(_ context.Context, target string) (plugin.Tree, string, error) {
	if target != "good" {
		return nil, "", fs.ErrNotExist
	}
	return tree{fstest.MapFS{"a/b": {Data: []byte("content")}, "c": {Data: []byte("x"), Mode: 0o755}}, s.closed}, "name", nil
}

type tree struct {
	fstest.MapFS
	closed *bool
}

func (t tree) Close() error { *t.closed = true; return errors.New("closing") }

func TestSource(t *testing.T) {
	closed := false
	s := must(t, source{closed: &closed}).(plugin.Source)
	if n, ok := s.Detect("good"); n != 7 || !ok {
		t.Error(n, ok)
	}
	if _, ok := s.Detect("bad"); ok {
		t.Error("bad detected")
	}
	if _, _, err := s.Open(ctx, "bad"); !errors.Is(err, fs.ErrNotExist) {
		t.Error(err)
	}
	tr, name, err := s.Open(ctx, "good")
	if err != nil || name != "name" {
		t.Fatal(name, err)
	}
	if err := fstest.TestFS(tr, "a/b", "c"); err != nil {
		t.Error(err)
	}
	f, err := tr.Open("a/b")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(iotest.OneByteReader(f)); err != nil || string(b) != "content" {
		t.Errorf("%q, %v", b, err)
	}
	_ = f.Close()
	if _, err := f.Read(make([]byte, 1)); err == nil {
		t.Error("read after Close")
	}
	if err := tr.Close(); err == nil || !closed {
		t.Errorf("close: %v", err)
	}
	if _, err := tr.Open("c"); err == nil {
		t.Error("open after Close")
	}
}

type reporter struct {
	base
	closed *bool
}

func (reporter) Formats() []string { return []string{"f"} }
func (r reporter) Close() error    { *r.closed = true; return nil }
func (reporter) Write(_ context.Context, s *model.Scan, format string, w io.Writer) error {
	if len(s.Components) == 0 {
		return plugin.ErrNoContent
	}
	_, err := io.WriteString(w, strings.Repeat(format, 3<<20)) // more than a chunk
	return err
}

func TestReporter(t *testing.T) {
	closed := false
	r := must(t, reporter{closed: &closed}).(plugin.Reporter)
	var buf bytes.Buffer
	if err := r.Write(ctx, testutil.SampleScan(), "f", &buf); err != nil || buf.Len() != 3<<20 {
		t.Errorf("%d bytes, %v", buf.Len(), err)
	}
	if err := r.Write(ctx, model.New(), "f", &buf); !errors.Is(err, plugin.ErrNoContent) {
		t.Errorf("nothing: %v", err)
	}
	if err := r.(io.Closer).Close(); err != nil || !closed {
		t.Errorf("close: %v, %v", closed, err)
	}
}
