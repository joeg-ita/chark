// Package dir is the source for a directory on disk (a codebase, an unpacked artifact).
package dir

import (
	"context"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "dir"

// Factory creates the source.
func Factory(map[string]any, *slog.Logger) (plugin.Plugin, error) { return source{}, nil }

type source struct{}

func (source) Name() string  { return Name }
func (source) Offline() bool { return true }

func (source) Detect(target string) (int, bool) {
	st, err := os.Stat(target)
	if err != nil || !st.IsDir() {
		return 0, false
	}
	return 10, true
}

func (source) Open(_ context.Context, target string) (plugin.Tree, string, error) {
	abs, err := filepath.Abs(target)
	if err != nil {
		return nil, "", err
	}
	return tree{os.DirFS(abs)}, filepath.Base(abs), nil
}

type tree struct{ fs.FS }

func (tree) Close() error { return nil }
