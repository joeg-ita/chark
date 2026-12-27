package engine

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
	"github.com/joeg-ita/chark/plugins/source/dir"
	"github.com/joeg-ita/chark/plugins/source/file"
)

// fakeCataloger runs fn on the files with the given extension.
type fakeCataloger struct {
	name, ext string
	fn        func(in plugin.Input) (*model.Partial, error)
}

func (f fakeCataloger) Name() string                  { return f.name }
func (f fakeCataloger) Match(fi plugin.FileInfo) bool { return fi.Ext() == f.ext }
func (f fakeCataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	return f.fn(in)
}

type fakeDetector struct{ err error }

func (fakeDetector) Name() string                  { return "detector" }
func (fakeDetector) Match(fi plugin.FileInfo) bool { return fi.Ext() == ".pem" }
func (f fakeDetector) Detect(_ context.Context, in plugin.Input) (*model.Partial, error) {
	return &model.Partial{CryptoAssets: []*model.CryptoAsset{{ID: "k", Evidence: []model.Evidence{{Location: in.File().Location}}}}}, f.err
}

type funcAnalyzer struct {
	fakeAnalyzer
	fn func(*model.Scan) error
}

func (f funcAnalyzer) Analyze(_ context.Context, s *model.Scan) error { return f.fn(s) }

func newEngine(t *testing.T, mutate func(*config.Scan), plugins ...plugin.Plugin) *Engine {
	t.Helper()
	reg := plugin.NewRegistry()
	log := slog.New(slog.DiscardHandler)
	add := func(name string, f plugin.Factory) {
		if err := reg.Register(name, f, plugin.Info{}); err != nil {
			t.Fatal(err)
		}
		if err := reg.Activate(name, nil, log); err != nil {
			t.Fatal(err)
		}
	}
	add(dir.Name, dir.Factory)
	add(file.Name, file.Factory)
	for _, p := range plugins {
		add(p.Name(), func(map[string]any, *slog.Logger) (plugin.Plugin, error) { return p, nil })
	}
	cfg := config.Default().Scan
	if mutate != nil {
		mutate(&cfg)
	}
	return New(reg, cfg, log)
}

func target(t *testing.T, files map[string][]byte) string {
	t.Helper()
	root := t.TempDir()
	for n, b := range files {
		p := filepath.Join(root, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func scan(t *testing.T, e *Engine, root string) *model.Scan {
	t.Helper()
	s, err := e.Run(context.Background(), Options{Target: root})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func hasWarning(s *model.Scan, location, msg string) bool {
	for _, w := range s.Metadata.Warnings {
		if w.Location == location && strings.Contains(w.Message, msg) {
			return true
		}
	}
	return false
}

func TestPluginFailuresAreWarnings(t *testing.T) {
	e := newEngine(t, nil,
		fakeCataloger{"panics", ".a", func(plugin.Input) (*model.Partial, error) { panic("kaboom") }},
		fakeCataloger{"partial", ".b", func(plugin.Input) (*model.Partial, error) {
			return &model.Partial{Components: []*model.Component{{ID: "c", Name: "kept", Locations: []string{"x.b"}}}}, errors.New("half read")
		}},
		fakeDetector{err: errors.New("bad pem")},
		funcAnalyzer{fakeAnalyzer{name: "analyzer"}, func(*model.Scan) error { return errors.New("no data") }},
	)
	s := scan(t, e, target(t, map[string][]byte{"x.a": []byte("1"), "x.b": []byte("1"), "x.pem": []byte("1")}))
	for loc, msg := range map[string]string{"x.a": "kaboom", "x.b": "half read", "x.pem": "bad pem", "": "no data"} {
		if !hasWarning(s, loc, msg) {
			t.Errorf("no warning %q at %q: %v", msg, loc, s.Metadata.Warnings)
		}
	}
	if s.Component("c") == nil || len(s.CryptoAssets) != 1 {
		t.Error("the partial result of a failed plugin was lost")
	}
}

func TestAnalyzers(t *testing.T) {
	ok := funcAnalyzer{fakeAnalyzer{name: "ok"}, func(s *model.Scan) error {
		s.Findings = append(s.Findings, model.Finding{ID: "f"})
		return nil
	}}
	if s := scan(t, newEngine(t, nil, ok), target(t, nil)); len(s.Findings) != 1 {
		t.Errorf("findings = %v", s.Findings)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stop := funcAnalyzer{fakeAnalyzer{name: "stop"}, func(*model.Scan) error { cancel(); return errors.New("interrupted") }}
	if _, err := newEngine(t, nil, stop).Run(ctx, Options{Target: target(t, nil)}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled during the analysis: %v", err)
	}

	x := fakeAnalyzer{name: "x", requires: []string{"y"}, provides: []string{"x"}}
	y := fakeAnalyzer{name: "y", requires: []string{"x"}, provides: []string{"y"}}
	if _, err := newEngine(t, nil, x, y).Run(context.Background(), Options{Target: target(t, nil)}); err == nil {
		t.Error("analyzer cycle accepted")
	}
}

func TestForcedSource(t *testing.T) {
	e := newEngine(t, nil)
	root := target(t, map[string][]byte{"a.txt": []byte("1")})
	s, err := e.Run(context.Background(), Options{Target: root, Source: "dir"})
	if err != nil || s.Metadata.Target.Source != "dir" {
		t.Errorf("forced source: %v", err)
	}
	if _, err := e.Run(context.Background(), Options{Target: root, Source: "oci"}); err == nil || !strings.Contains(err.Error(), "not active") {
		t.Errorf("unknown source: %v", err)
	}
	if _, err := e.Run(context.Background(), Options{Target: root, Source: "file"}); err == nil || !strings.Contains(err.Error(), "opening") {
		t.Errorf("source that cannot open the target: %v", err)
	}
}

func TestInputInsideArchive(t *testing.T) {
	var got []string
	e := newEngine(t, func(c *config.Scan) { c.ArchiveExtensions = []string{"BOX", ".crate"} },
		fakeCataloger{"reader", ".txt", func(in plugin.Input) (*model.Partial, error) {
			rc, err := in.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			streamed, err := io.ReadAll(rc)
			if err != nil {
				return nil, err
			}
			ra, size, err := in.ReaderAt()
			if err != nil {
				return nil, err
			}
			random := make([]byte, size)
			if _, err := ra.ReadAt(random, 0); err != nil && err != io.EOF {
				return nil, err
			}
			sibling, err := fs.ReadFile(in.Tree(), "sibling.md")
			if err != nil {
				return nil, err
			}
			if _, err := in.Archive(); !errors.Is(err, plugin.ErrNotArchive) {
				return nil, fmt.Errorf("Archive() on a text file: %v", err)
			}
			got = append(got, in.File().Location, string(streamed), string(random), string(sibling))
			return nil, nil
		}})
	s := scan(t, e, target(t, map[string][]byte{
		"a.box": plugintest.Zip(map[string][]byte{"f.txt": []byte("body"), "sibling.md": []byte("next")}),
	}))
	if want := "a.box!/f.txt|body|body|next"; strings.Join(got, "|") != want {
		t.Errorf("got %q, want %q; warnings %v", got, want, s.Metadata.Warnings)
	}
}

func TestArchivesThatCannotBeOpened(t *testing.T) {
	s := scan(t, newEngine(t, nil), target(t, map[string][]byte{
		"broken.jar": append([]byte("PK\x03\x04"), "garbage"...),
		"broken.tgz": []byte("not gzip"),
		"broken.tar": bytes.Repeat([]byte("x"), 1024),
		"text.jar":   []byte("not a zip at all"),
		"empty.jar":  nil,
	}))
	for _, loc := range []string{"broken.jar", "broken.tgz", "broken.tar"} {
		if !hasWarning(s, loc, "opening archive") {
			t.Errorf("no warning for %s: %v", loc, s.Metadata.Warnings)
		}
	}
	if len(s.Metadata.Warnings) != 3 || s.Metadata.Stats.Archives != 0 {
		t.Errorf("warnings %v, stats %+v", s.Metadata.Warnings, s.Metadata.Stats)
	}
}

func tarOf(t *testing.T, entries ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e[0], Size: int64(len(e[1])), Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestTarLimitsAndDuplicates(t *testing.T) {
	var got []string
	e := newEngine(t, func(c *config.Scan) { c.MaxNestedSize = 10; c.Parallelism = 1 },
		fakeCataloger{"reader", ".txt", func(in plugin.Input) (*model.Partial, error) {
			b, err := plugin.ReadAll(in, 100)
			got = append(got, in.File().Path+"="+string(b))
			return nil, err
		}})
	s := scan(t, e, target(t, map[string][]byte{
		"a.tar": tarOf(t, [2]string{"dup.txt", "first"}, [2]string{"dup.txt", "second"}, [2]string{"big.txt", "over ten bytes"}),
	}))
	if len(got) != 1 || got[0] != "dup.txt=first" {
		t.Errorf("files read: %v", got)
	}
	if !hasWarning(s, "a.tar!/big.txt", "size limits") {
		t.Errorf("warnings = %v", s.Metadata.Warnings)
	}
}

func TestSizeLimits(t *testing.T) {
	files := map[string][]byte{
		"outer.zip": plugintest.Zip(map[string][]byte{"inner.zip": plugintest.Zip(map[string][]byte{"x": []byte("1")})}),
	}
	s := scan(t, newEngine(t, func(c *config.Scan) { c.MaxNestedSize = 10 }), target(t, files))
	if !hasWarning(s, "outer.zip!/inner.zip", "max_nested_size") {
		t.Errorf("warnings = %v", s.Metadata.Warnings)
	}
	s = scan(t, newEngine(t, func(c *config.Scan) { c.MaxFileSize = 10 }), target(t, files))
	if s.Metadata.Stats.Skipped != 1 || s.Metadata.Stats.Archives != 0 {
		t.Errorf("stats = %+v", s.Metadata.Stats)
	}
}

// The temporary files of a scan must not outlive it.
func TestTemporaryFilesAreRemoved(t *testing.T) {
	tmp := t.TempDir()
	root := target(t, map[string][]byte{"a.tar": tarOf(t, [2]string{"f.txt", "x"}), "b.tar": []byte(strings.Repeat("y", 1024))})
	t.Setenv("TMPDIR", tmp)
	scan(t, newEngine(t, nil), root)
	left, err := os.ReadDir(tmp)
	if err != nil || len(left) != 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
}

func TestLinkCrypto(t *testing.T) {
	s := model.New()
	s.Components = []*model.Component{{ID: RootID, Locations: []string{"."}}, {ID: "jar", Locations: []string{"a.war!/x.jar"}}, {ID: "dep", Locations: []string{"bin"}}, {ID: "main", Locations: []string{"bin"}}, {ID: "z", Locations: []string{"bin"}}}
	s.Relationships = []model.Relationship{{From: "main", To: "dep", Type: model.RelDependsOn}, {From: "main", To: "z", Type: model.RelDependsOn}}
	at := func(id string, locations ...string) {
		a := &model.CryptoAsset{ID: id}
		for _, l := range locations {
			a.Evidence = append(a.Evidence, model.Evidence{Location: l})
		}
		s.CryptoAssets = append(s.CryptoAssets, a)
	}
	at("nested", "a.war!/x.jar!/A.class", "a.war!/x.jar!/B.class")
	at("go", "bin")
	at("loose", "conf/a.pem")
	at("offered")
	linkCrypto(s)
	var got []string
	for _, r := range s.Relationships {
		if r.Type == model.RelUses {
			got = append(got, r.From+" "+r.To)
		}
	}
	if strings.Join(got, ", ") != "jar nested, main go, root loose" {
		t.Errorf("uses = %v", got)
	}
}
