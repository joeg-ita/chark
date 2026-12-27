package extplugin_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/external"
)

// The test binary is also a plugin: without environment, it knows it from its name.
func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case "chark-plugin-test":
		external.Serve(func(cfg map[string]any, log *slog.Logger) (plugin.Plugin, error) {
			log.Warn("started", "environment", os.Getenv("CHARK_SECRET")+"|"+os.Getenv("HOME"), "config", cfg)
			fmt.Fprintln(os.Stderr, "not from slog")
			return dying{}, nil
		})
		return
	case "chark-plugin-broken":
		os.Exit(3)
	}
	os.Exit(m.Run())
}

// dying ends the process when it finds the file "die".
type dying struct{}

func (dying) Name() string                 { return "test" }
func (dying) Match(f plugin.FileInfo) bool { return true }
func (dying) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	if in.File().Name() == "die" {
		os.Exit(1)
	}
	return nil, nil
}

type buffer struct {
	sync.Mutex
	bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.Lock(); defer b.Unlock(); return b.Buffer.Write(p) }
func (b *buffer) String() string              { b.Lock(); defer b.Unlock(); return b.Buffer.String() }

func sum(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// self returns a copy of the test binary with a name.
func self(t *testing.T, name string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name)
	if err := os.Link(exe, p); err != nil {
		b, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func activate(t *testing.T, name string, options map[string]any, log *slog.Logger) (*plugin.Registry, *config.Config, error) {
	t.Helper()
	cfg := config.Default()
	cfg.Plugins, cfg.Path, cfg.PluginDir = map[string]map[string]any{name: options}, "chark-server.yml", filepath.Join(t.TempDir(), "s")
	reg := app.NewPlugins()
	err := app.Activate(reg, cfg, app.Selection{}, log)
	t.Cleanup(func() { _ = reg.Close() })
	return reg, cfg, err
}

// The example of the documentation, built and used as an administrator would.
func TestExample(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "chark-plugin-composer")
	if out, err := exec.Command("go", "build", "-o", bin, "github.com/joeg-ita/chark/examples/chark-plugin-composer").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	dir := t.TempDir()
	lock := `{"packages":[{"name":"monolog/monolog","version":"2.9.1","license":["MIT"]}],"packages-dev":[{"name":"phpunit/phpunit","version":"10.0.0"}]}`
	if err := os.WriteFile(filepath.Join(dir, "composer.lock"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	for dev, want := range map[bool]int{true: 2, false: 1} {
		reg, cfg, err := activate(t, "composer", map[string]any{"include_dev": dev, "external": map[string]any{"command": bin, "sha256": sum(t, bin)}}, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		s, err := app.NewEngine(reg, cfg, slog.New(slog.DiscardHandler)).Run(context.Background(), engine.Options{Target: dir})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, c := range s.Components {
			if c.FoundBy == "composer" {
				n++
			}
		}
		if n != want || len(s.Metadata.Warnings) != 0 {
			b, _ := json.Marshal(s)
			t.Errorf("include_dev %v: %d packages, want %d\n%s", dev, n, want, b)
		}
		if err := reg.Close(); err != nil {
			t.Error(err)
		}
		if left, err := os.ReadDir(cfg.PluginDir); err != nil || len(left) != 0 {
			t.Errorf("left behind: %v, %v", left, err)
		}
	}
}

func TestProcess(t *testing.T) {
	t.Setenv("CHARK_SECRET", "s3cret")
	log := &buffer{}
	bin := self(t, "chark-plugin-test")
	reg, cfg, err := activate(t, "test", map[string]any{"x": 1, "external": map[string]any{"command": bin, "sha256": sum(t, bin)}}, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	// The two outputs of the plugin are read apart: one can arrive before the other.
	arrived := func(l string) bool {
		return strings.Contains(l, "not from slog") && strings.Contains(l, "msg=started") && strings.Contains(l, "environment=|")
	}
	for deadline := time.Now().Add(10 * time.Second); !arrived(log.String()); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("log: %s", log.String())
		}
	}
	if l := log.String(); !strings.Contains(l, `level=WARN msg=started plugin=test`) || !strings.Contains(l, "environment=|") || strings.Contains(l, "s3cret") || strings.Contains(l, os.Getenv("HOME")+" ") {
		t.Errorf("log: %s", l)
	}
	// A plugin that dies does not take the scan with it, and it is not silent.
	dir := t.TempDir()
	for _, n := range []string{"a", "die", "z1", "z2", "z3"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.Scan.Parallelism = 1
	s, err := app.NewEngine(reg, cfg, slog.New(slog.DiscardHandler)).Run(context.Background(), engine.Options{Target: dir})
	if err != nil {
		t.Fatal(err)
	}
	if w := fmt.Sprint(s.Metadata.Warnings); !strings.Contains(w, "the plugin stopped") || len(s.Metadata.Warnings) > 3 {
		t.Errorf("warnings: %s", w)
	}
}

func TestRefused(t *testing.T) {
	bin, broken := self(t, "chark-plugin-test"), self(t, "chark-plugin-broken")
	good := sum(t, bin)
	for name, c := range map[string]struct {
		plugin   string
		external any
		want     string
	}{
		"another file":  {"test", map[string]any{"command": bin, "sha256": strings.Repeat("0", 64)}, "its SHA-256 is not"},
		"relative path": {"test", map[string]any{"command": "plugin", "sha256": good}, "absolute path"},
		"no hash":       {"test", map[string]any{"command": bin}, "external.sha256"},
		"unknown key":   {"test", map[string]any{"command": bin, "sha256": good, "args": "x"}, "args"},
		"not a map":     {"test", true, "must have command"},
		"no file":       {"test", map[string]any{"command": "/none", "sha256": good}, "/none"},
		"not a plugin":  {"test", map[string]any{"command": broken, "sha256": sum(t, broken)}, "chark-plugin-broken"},
		"other name":    {"wrong", map[string]any{"command": bin, "sha256": good}, "wrong"},
		"a built-in":    {"npm", map[string]any{"command": bin, "sha256": good}, "npm"},
	} {
		if _, _, err := activate(t, c.plugin, map[string]any{"external": c.external}, slog.New(slog.DiscardHandler)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}
