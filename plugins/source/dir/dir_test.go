package dir

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/joeg-ita/chark/pkg/plugin"
)

func TestSource(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "sub", "a.txt")
	if err := os.WriteFile(file, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	src := p.(plugin.Source)
	if src.Name() != Name || !plugin.IsOffline(p) {
		t.Errorf("name %q", src.Name())
	}
	if c, ok := src.Detect(root); !ok || c <= 0 {
		t.Errorf("directory not detected: %d %v", c, ok)
	}
	for _, target := range []string{file, filepath.Join(root, "missing")} {
		if _, ok := src.Detect(target); ok {
			t.Errorf("%s detected as a directory", target)
		}
	}
	tree, name, err := src.Open(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := fs.ReadFile(tree, "sub/a.txt"); err != nil || string(b) != "hello" || name != "repo" {
		t.Errorf("name %q, content %q, %v", name, b, err)
	}
	if err := tree.Close(); err != nil {
		t.Error(err)
	}
}

// "." must take the name of the real directory.
func TestRelativeTarget(t *testing.T) {
	root := filepath.Join(t.TempDir(), "project")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(root)
	if _, name, err := (source{}).Open(context.Background(), "."); err != nil || name != "project" {
		t.Errorf("name %q, %v", name, err)
	}
}
