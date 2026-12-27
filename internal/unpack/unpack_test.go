package unpack

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func targz(t *testing.T, hs ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range hs {
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.CopyN(tw, zeros{}, h.Size); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func extract(t *testing.T, b []byte, maxBytes, maxFiles int64) (string, int, error) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	d, err := Open(dir, maxBytes, maxFiles)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	n, err := TarGz(context.Background(), bytes.NewReader(b), d)
	return dir, n, err
}

func TestTarGz(t *testing.T) {
	dir, skipped, err := extract(t, targz(t,
		tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		tar.Header{Name: "./empty/", Typeflag: tar.TypeDir, Mode: 0o755},
		tar.Header{Name: "./a/b/tool", Typeflag: tar.TypeReg, Mode: 0o755, Size: 10},
		tar.Header{Name: "plain", Typeflag: tar.TypeReg, Mode: 0o644},
		tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		tar.Header{Name: "hard", Typeflag: tar.TypeLink, Linkname: "plain"},
		tar.Header{Name: "pipe", Typeflag: tar.TypeFifo},
	), 10, 10)
	if err != nil || skipped != 3 {
		t.Fatalf("skipped %d, %v", skipped, err)
	}
	for name, mode := range map[string]os.FileMode{"empty": os.ModeDir | 0o700, "a/b/tool": 0o700, "plain": 0o600} {
		if st, err := os.Lstat(filepath.Join(dir, name)); err != nil || st.Mode() != mode {
			t.Errorf("%s: %v, %v", name, st, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "link")); err == nil {
		t.Error("a link was created")
	}
}

func TestRefused(t *testing.T) {
	reg := func(name string, size int64) tar.Header {
		return tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: size}
	}
	for name, c := range map[string]struct {
		archive []byte
		want    error
	}{
		"parent":       {targz(t, reg("../x", 1)), ErrPath},
		"inner parent": {targz(t, reg("a/../../x", 1)), ErrPath},
		"absolute":     {targz(t, reg("/etc/x", 1)), ErrPath},
		"directory":    {targz(t, tar.Header{Name: "../d/", Typeflag: tar.TypeDir}), ErrPath},
		"bomb":         {targz(t, reg("a", 60<<10), reg("b", 60<<10)), ErrTooLarge},
		"many files":   {targz(t, reg("1", 0), reg("2", 0), reg("3", 0), reg("4", 0)), ErrTooMany},
		"many links": {targz(t, tar.Header{Name: "1", Typeflag: tar.TypeSymlink}, tar.Header{Name: "2", Typeflag: tar.TypeSymlink},
			tar.Header{Name: "3", Typeflag: tar.TypeSymlink}, tar.Header{Name: "4", Typeflag: tar.TypeSymlink}), ErrTooMany},
		"duplicate":        {targz(t, reg("a", 1), reg("a", 1)), os.ErrExist},
		"file as a parent": {targz(t, reg("a", 1), reg("a/b", 1)), nil},
		"not gzip":         {[]byte("this is not compressed"), gzip.ErrHeader},
		"truncated":        {targz(t, reg("a", 60<<10))[:60], nil},
	} {
		if _, _, err := extract(t, c.archive, 100<<10, 3); err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	d, err := Open(dir, 10, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := Open(dir, 1, 1); err == nil {
		t.Error("existing directory accepted")
	}
	if err := d.File("short", false, 5, strings.NewReader("abc")); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("short: %v", err)
	}
	if err := d.File("negative", false, -1, strings.NewReader("")); !errors.Is(err, ErrTooLarge) {
		t.Errorf("negative: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := TarGz(ctx, bytes.NewReader(targz(t, tar.Header{Name: "a"})), d); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
	if _, err := (ctxReader{ctx, zeros{}}).Read(nil); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled read: %v", err)
	}
}
