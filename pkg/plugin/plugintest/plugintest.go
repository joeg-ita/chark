// Package plugintest helps testing plugins without the engine: it builds plugin.Input
// values from bytes and zip archives in memory.
package plugintest

import (
	"archive/zip"
	"bytes"
	"io"
	"io/fs"
	"path"
	"slices"
	"testing/fstest"

	"github.com/joeg-ita/chark/pkg/plugin"
)

// Input is an in-memory plugin.Input.
type Input struct {
	fi   plugin.FileInfo
	tree fstest.MapFS
	data []byte
}

// NewInput returns an input for a file at path p with the given content. Other files of
// the same tree can be added with siblings (path → content).
func NewInput(p string, data []byte, siblings map[string][]byte) *Input {
	tree := fstest.MapFS{p: {Data: data}}
	for k, v := range siblings {
		tree[k] = &fstest.MapFile{Data: v}
	}
	h := data
	if len(h) > 512 {
		h = h[:512]
	}
	return &Input{
		fi:   plugin.FileInfo{Path: p, Location: p, Size: int64(len(data)), Header: h},
		tree: tree,
		data: data,
	}
}

// WithLocation changes the location (e.g. to simulate a nested file).
func (in *Input) WithLocation(loc string) *Input { in.fi.Location = loc; return in }

func (in *Input) File() plugin.FileInfo        { return in.fi }
func (in *Input) Tree() fs.FS                  { return in.tree }
func (in *Input) Open() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(in.data)), nil }
func (in *Input) ReaderAt() (io.ReaderAt, int64, error) {
	return bytes.NewReader(in.data), int64(len(in.data)), nil
}

// Archive opens the content as a zip archive.
func (in *Input) Archive() (fs.FS, error) {
	zr, err := zip.NewReader(bytes.NewReader(in.data), int64(len(in.data)))
	if err != nil {
		return nil, plugin.ErrNotArchive
	}
	return zr, nil
}

// Zip builds a zip archive from path → content, in the order of names (or sorted).
func Zip(files map[string][]byte) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		w, err := zw.Create(path.Clean(n))
		if err != nil {
			panic(err)
		}
		if _, err := w.Write(files[n]); err != nil {
			panic(err)
		}
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}
