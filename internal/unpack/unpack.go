// Package unpack writes untrusted files into a directory, within limits. Nothing can be
// written outside of it, and only directories and regular files are ever created.
package unpack

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// Errors for content that is refused.
var (
	ErrTooLarge = errors.New("the files are over the size limit")
	ErrTooMany  = errors.New("too many files")
	ErrPath     = errors.New("unsafe or invalid path")
)

// MaxFiles is the default limit on the number of files and directories.
const MaxFiles = 500_000

// Dir is a directory being filled.
type Dir struct {
	root         *os.Root
	bytes, files int64 // still allowed
}

// Open creates the directory, which must not exist. At most maxBytes can be written.
func Open(dir string, maxBytes, maxFiles int64) (*Dir, error) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Dir{root: root, bytes: maxBytes, files: maxFiles}, nil
}

// Close releases the directory; the files stay.
func (d *Dir) Close() error { return d.root.Close() }

func (d *Dir) add(name string) error {
	if !fs.ValidPath(name) {
		return fmt.Errorf("%w: %q", ErrPath, name)
	}
	if d.files--; d.files < 0 {
		return ErrTooMany
	}
	return nil
}

// Mkdir creates a directory and its parents.
func (d *Dir) Mkdir(name string) error {
	if err := d.add(name); err != nil {
		return err
	}
	return d.root.MkdirAll(name, 0o700)
}

// File creates a file of the given size, and the directories above it.
func (d *Dir) File(name string, executable bool, size int64, r io.Reader) error {
	if err := d.add(name); err != nil {
		return err
	}
	if size < 0 || size > d.bytes {
		return ErrTooLarge
	}
	if dir := path.Dir(name); dir != "." {
		if err := d.root.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	mode := fs.FileMode(0o600)
	if executable {
		mode = 0o700
	}
	f, err := d.root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(r, size))
	d.bytes -= n
	if err = errors.Join(err, f.Close()); err == nil && n < size {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// Remove deletes a file, to write it again.
func (d *Dir) Remove(name string) error { return d.root.Remove(name) }

// TarGz extracts a compressed tar. Links and special files are not created: it returns how
// many there were.
func TarGz(ctx context.Context, r io.Reader, d *Dir) (skipped int, err error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("not a tar.gz: %w", err)
	}
	defer gz.Close()
	// The decompression goes on while the files are written.
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.CopyBuffer(struct{ io.Writer }{pw}, struct{ io.Reader }{gz}, make([]byte, 256<<10))
		pw.CloseWithError(err)
	}()
	defer func() {
		pr.Close() // it stops the copy, that must not read r after the return
		<-done
	}()
	tr := tar.NewReader(bufio.NewReaderSize(pr, 256<<10))
	for {
		if err := ctx.Err(); err != nil {
			return skipped, err
		}
		h, err := tr.Next()
		if err == io.EOF {
			return skipped, nil
		}
		if err != nil {
			return skipped, fmt.Errorf("reading the tar: %w", err)
		}
		name := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
		switch h.Typeflag {
		case tar.TypeDir:
			if name != "" && name != "." {
				err = d.Mkdir(name)
			}
		case tar.TypeReg:
			err = d.File(name, h.Mode&0o111 != 0, h.Size, ctxReader{ctx, tr})
		default:
			skipped++
			err = d.add(name)
		}
		if err != nil {
			return skipped, err
		}
	}
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
