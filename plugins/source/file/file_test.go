package file

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/joeg-ita/chark/pkg/plugin"
)

func TestSource(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "app.jar")
	for _, p := range []string{target, filepath.Join(dir, "secret.txt")} {
		if err := os.WriteFile(p, []byte("content"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	src := p.(plugin.Source)
	if src.Name() != Name || !plugin.IsOffline(p) {
		t.Errorf("name %q", src.Name())
	}
	if _, ok := src.Detect(target); !ok {
		t.Error("file not detected")
	}
	for _, bad := range []string{dir, filepath.Join(dir, "missing")} {
		if _, ok := src.Detect(bad); ok {
			t.Errorf("%s detected as a file", bad)
		}
		if _, _, err := src.Open(context.Background(), bad); err == nil {
			t.Errorf("%s opened as a file", bad)
		}
	}
	tree, name, err := src.Open(context.Background(), target)
	if err != nil || name != "app.jar" {
		t.Fatalf("name %q, %v", name, err)
	}
	defer tree.Close()
	if err := fstest.TestFS(tree, "app.jar"); err != nil {
		t.Error(err)
	}
	// Only the target is reachable, not the files next to it.
	if _, err := tree.Open("secret.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("sibling file: %v", err)
	}
}

func TestRootDirectory(t *testing.T) {
	target := filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	tree, _, err := (source{}).Open(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	root, err := tree.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	st, err := root.Stat()
	if err != nil || !st.IsDir() || st.Name() != "." || st.Size() != 0 || !st.ModTime().IsZero() || st.Sys() != nil {
		t.Errorf("stat = %v, %v", st, err)
	}
	if _, err := root.Read(make([]byte, 1)); err == nil {
		t.Error("a directory was read as a file")
	}
}
