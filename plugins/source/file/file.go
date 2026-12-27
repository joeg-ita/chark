// Package file is the source for a single file: an artifact (jar, war, ear, wheel, binary,
// tarball) or a manifest. The tree contains only that file; the engine opens it if it is an
// archive.
package file

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "file"

// Factory creates the source.
func Factory(map[string]any, *slog.Logger) (plugin.Plugin, error) { return source{}, nil }

type source struct{}

func (source) Name() string  { return Name }
func (source) Offline() bool { return true }

func (source) Detect(target string) (int, bool) {
	st, err := os.Stat(target)
	if err != nil || !st.Mode().IsRegular() {
		return 0, false
	}
	return 10, true
}

func (source) Open(_ context.Context, target string) (plugin.Tree, string, error) {
	abs, err := filepath.Abs(target)
	if err != nil {
		return nil, "", err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, "", err
	}
	if !st.Mode().IsRegular() {
		return nil, "", errors.New("not a regular file")
	}
	return &single{path: abs, info: st}, st.Name(), nil
}

// single is an fs.FS with one file at its root.
type single struct {
	path string
	info fs.FileInfo
}

func (s *single) Close() error { return nil }

func (s *single) Open(name string) (fs.File, error) {
	switch name {
	case ".":
		return &rootDir{s: s}, nil
	case s.info.Name():
		return os.Open(s.path)
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
}

// rootDir is the directory "." containing only the file.
type rootDir struct {
	s    *single
	read bool
}

func (d *rootDir) Stat() (fs.FileInfo, error) { return dirInfo{}, nil }
func (d *rootDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: ".", Err: errors.New("is a directory")}
}
func (d *rootDir) Close() error { return nil }

func (d *rootDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if d.read {
		if n > 0 {
			return nil, io.EOF
		}
		return nil, nil
	}
	d.read = true
	return []fs.DirEntry{fs.FileInfoToDirEntry(d.s.info)}, nil
}

type dirInfo struct{}

func (dirInfo) Name() string       { return "." }
func (dirInfo) Size() int64        { return 0 }
func (dirInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o555 }
func (dirInfo) ModTime() time.Time { return time.Time{} }
func (dirInfo) IsDir() bool        { return true }
func (dirInfo) Sys() any           { return nil }
