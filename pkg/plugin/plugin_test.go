package plugin

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
)

type named string

func (n named) Name() string { return string(n) }

// all implements every kind, Offliner and io.Closer.
type all struct {
	named
	closeErr error
}

func (all) Offline() bool                                               { return true }
func (all) Open(context.Context, string) (Tree, string, error)          { return nil, "", nil }
func (all) Match(FileInfo) bool                                         { return false }
func (all) Catalog(context.Context, Input) (*model.Partial, error)      { return nil, nil }
func (all) Requires() []string                                          { return nil }
func (all) Provides() []string                                          { return nil }
func (all) Analyze(context.Context, *model.Scan) error                  { return nil }
func (all) Formats() []string                                           { return nil }
func (all) Write(context.Context, *model.Scan, string, io.Writer) error { return nil }
func (a all) Close() error                                              { return a.closeErr }

// detector implements only CryptoDetector (its Detect differs from the one of Source).
type detector struct{ named }

func (detector) Match(FileInfo) bool                                   { return false }
func (detector) Detect(context.Context, Input) (*model.Partial, error) { return nil, nil }

type source struct{ named }

func (source) Detect(string) (int, bool)                          { return 0, false }
func (source) Open(context.Context, string) (Tree, string, error) { return nil, "", nil }

func TestKindsAndOffline(t *testing.T) {
	cases := []struct {
		p       Plugin
		kinds   []string
		offline bool
	}{
		{named("none"), nil, false},
		{source{}, []string{KindSource}, false},
		{detector{}, []string{KindCryptoDetector}, false},
		{all{}, []string{KindCataloger, KindAnalyzer, KindReporter}, true},
	}
	for _, c := range cases {
		if got := Kinds(c.p); !slices.Equal(got, c.kinds) {
			t.Errorf("Kinds(%T) = %v, want %v", c.p, got, c.kinds)
		}
		if got := IsOffline(c.p); got != c.offline {
			t.Errorf("IsOffline(%T) = %v", c.p, got)
		}
	}
}

func TestFileInfo(t *testing.T) {
	f := FileInfo{Path: "lib/App.JAR", Header: []byte("PK\x03\x04rest")}
	if f.Name() != "App.JAR" || f.Ext() != ".jar" {
		t.Errorf("name %q, ext %q", f.Name(), f.Ext())
	}
	if !f.HasMagic([]byte("no"), []byte("PK")) || f.HasMagic([]byte("no")) || f.HasMagic() {
		t.Error("HasMagic")
	}
}

func TestDecodeConfig(t *testing.T) {
	var out struct {
		Name string `yaml:"name"`
	}
	if err := DecodeConfig(nil, &out); err != nil {
		t.Errorf("empty: %v", err)
	}
	if err := DecodeConfig(map[string]any{"name": "x"}, &out); err != nil || out.Name != "x" {
		t.Errorf("decoded %+v, %v", out, err)
	}
	if err := DecodeConfig(map[string]any{"nmae": "x"}, &out); err == nil || !strings.Contains(err.Error(), "nmae") {
		t.Errorf("unknown key: %v", err)
	}
}

func TestPermanent(t *testing.T) {
	cause := errors.New("bad request")
	err := Permanent(cause)
	if !errors.Is(err, ErrPermanent) || !errors.Is(err, cause) || err.Error() != "bad request" {
		t.Errorf("err = %v", err)
	}
	if errors.Is(cause, ErrPermanent) || Permanent(nil) != nil {
		t.Error("plain or nil error marked as permanent")
	}
}

// fakeInput declares a size that may differ from the content.
type fakeInput struct {
	size    int64
	data    string
	openErr error
}

func (f fakeInput) File() FileInfo                        { return FileInfo{Location: "f", Size: f.size} }
func (f fakeInput) Tree() fs.FS                           { return nil }
func (f fakeInput) ReaderAt() (io.ReaderAt, int64, error) { return nil, 0, nil }
func (f fakeInput) Archive() (fs.FS, error)               { return nil, ErrNotArchive }
func (f fakeInput) Open() (io.ReadCloser, error) {
	if f.openErr != nil {
		return nil, f.openErr
	}
	return io.NopCloser(strings.NewReader(f.data)), nil
}

func TestReadAll(t *testing.T) {
	if b, err := ReadAll(fakeInput{size: 4, data: "abcd"}, 4); err != nil || string(b) != "abcd" {
		t.Errorf("got %q, %v", b, err)
	}
	if _, err := ReadAll(fakeInput{size: 5, data: "abcde"}, 4); err == nil {
		t.Error("declared size over the limit accepted")
	}
	if _, err := ReadAll(fakeInput{size: 1, data: "abcde"}, 4); err == nil {
		t.Error("real size over the limit accepted")
	}
	boom := errors.New("boom")
	if _, err := ReadAll(fakeInput{openErr: boom}, 4); !errors.Is(err, boom) {
		t.Errorf("open error: %v", err)
	}
}

func factoryOf(p Plugin, err error) Factory {
	return func(map[string]any, *slog.Logger) (Plugin, error) { return p, err }
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	boom := errors.New("boom")
	register := func(name string, f Factory) {
		t.Helper()
		if err := r.Register(name, f, Info{Description: name}); err != nil {
			t.Fatal(err)
		}
	}
	register("b", factoryOf(all{named: "b", closeErr: boom}, nil))
	register("a", factoryOf(detector{"a"}, nil))
	register("fails", factoryOf(nil, boom))
	register("alias", factoryOf(named("other"), nil))

	if err := r.Register("a", nil, Info{}); err == nil {
		t.Error("duplicate registration accepted")
	}
	if got := r.Registered(); !slices.Equal(got, []string{"a", "alias", "b", "fails"}) {
		t.Errorf("registered = %v", got)
	}
	if info, ok := r.Info("a"); !ok || info.Description != "a" {
		t.Errorf("info = %v, %v", info, ok)
	}
	if _, ok := r.Info("missing"); ok {
		t.Error("info of an unknown plugin")
	}

	log := slog.New(slog.DiscardHandler)
	for _, n := range []string{"b", "a"} {
		if err := r.Activate(n, nil, log); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Activate("fails", nil, log); !errors.Is(err, boom) {
		t.Errorf("factory error: %v", err)
	}
	for _, n := range []string{"missing", "alias"} {
		if err := r.Activate(n, nil, log); err == nil {
			t.Errorf("%s activated", n)
		}
	}
	unclosed := errors.New("closed")
	register("misnamed", factoryOf(all{named: "other", closeErr: unclosed}, nil))
	if err := r.Activate("misnamed", nil, log); !errors.Is(err, unclosed) {
		t.Errorf("a refused plugin was not closed: %v", err)
	}
	if got := r.Active(); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("active = %v", got)
	}
	if _, ok := r.Get("alias"); ok {
		t.Error("a refused plugin is active")
	}
	if got := Of[Reporter](r); len(got) != 1 || got[0].Name() != "b" {
		t.Errorf("reporters = %v", got)
	}
	if err := r.Close(); !errors.Is(err, boom) || !strings.Contains(err.Error(), `"b"`) {
		t.Errorf("close: %v", err)
	}
}
