package engine

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// headerSize is the number of bytes read for magic-number checks.
const headerSize = 512

// memLimit: nested files up to this size are buffered in memory, larger ones in a temp file.
const memLimit = 64 << 20

var zipMagic = []byte("PK\x03\x04")

// walk visits a tree. Files are processed in parallel while a slot of the semaphore is
// free, otherwise inline by the calling goroutine: nested walks never wait for a slot,
// so they cannot deadlock.
func (v *visitor) walk(tree fs.FS, prefix string, depth int) {
	var wg sync.WaitGroup
	err := fs.WalkDir(tree, ".", func(p string, d fs.DirEntry, err error) error {
		if ctxErr := v.ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			v.scan.Warn("", prefix+p, err.Error())
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p != "." && excluded(v.cfg.Exclude, p) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		select {
		case v.sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer func() { <-v.sem; wg.Done() }()
				v.file(tree, p, prefix, depth, d)
			}()
		default:
			v.file(tree, p, prefix, depth, d)
		}
		return nil
	})
	wg.Wait()
	if err != nil && v.ctx.Err() == nil {
		v.scan.Warn("", prefix, err.Error())
	}
}

// file processes one file: plugins first, then the visit of its content if it is an archive.
func (v *visitor) file(tree fs.FS, p, prefix string, depth int, d fs.DirEntry) {
	loc := prefix + p
	defer func() {
		if r := recover(); r != nil {
			v.scan.Warn("", loc, fmt.Sprintf("panic: %v\n%s", r, debug.Stack()))
		}
	}()
	info, err := d.Info()
	if err != nil {
		v.scan.Warn("", loc, err.Error())
		return
	}
	v.files.Add(1)
	v.bytes.Add(info.Size())
	if info.Size() > int64(v.cfg.MaxFileSize) {
		v.skipped.Add(1)
		return
	}
	fi := plugin.FileInfo{Path: p, Location: loc, Size: info.Size(), Mode: info.Mode(), Depth: depth}

	var cats []plugin.Cataloger
	var dets []plugin.CryptoDetector
	archive := v.archiveKind(fi) != ""
	if info.Size() > 0 {
		fi.Header = readHeader(tree, p)
	}
	for _, c := range v.catalogers {
		if c.Match(fi) {
			cats = append(cats, c)
		}
	}
	for _, dt := range v.detectors {
		if dt.Match(fi) {
			dets = append(dets, dt)
		}
	}
	if !archive && len(cats) == 0 && len(dets) == 0 {
		return
	}

	in := &input{v: v, tree: tree, fi: fi}
	defer in.cleanup()
	for _, c := range cats {
		part, err := c.Catalog(v.ctx, in)
		if err != nil {
			v.scan.Warn(c.Name(), loc, err.Error())
		}
		v.scan.Merge(part)
	}
	for _, dt := range dets {
		part, err := dt.Detect(v.ctx, in)
		if err != nil {
			v.scan.Warn(dt.Name(), loc, err.Error())
		}
		v.scan.Merge(part)
	}
	if !archive {
		return
	}
	if depth >= v.cfg.MaxDepth {
		v.scan.Warn("", loc, fmt.Sprintf("archive not opened: nesting over max_depth %d", v.cfg.MaxDepth))
		return
	}
	sub, err := in.Archive()
	if err != nil {
		if !errors.Is(err, plugin.ErrNotArchive) {
			v.scan.Warn("", loc, "opening archive: "+err.Error())
		}
		return
	}
	v.archives.Add(1)
	v.walk(sub, loc+model.LocationSep, depth+1)
}

// archiveKind returns "zip", "tar", "tgz" or "".
func (v *visitor) archiveKind(f plugin.FileInfo) string {
	name := strings.ToLower(f.Name())
	switch {
	case strings.HasSuffix(name, ".tar"):
		return "tar"
	case strings.HasSuffix(name, ".tar.gz"), strings.HasSuffix(name, ".tgz"):
		return "tgz"
	case v.archiveExt[f.Ext()]:
		return "zip"
	}
	return ""
}

func readHeader(tree fs.FS, p string) []byte {
	f, err := tree.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, headerSize)
	n, _ := io.ReadFull(f, buf)
	return buf[:n]
}

// excluded reports whether p matches an exclude pattern.
func excluded(patterns []string, p string) bool {
	base := path.Base(p)
	for _, pat := range patterns {
		switch {
		case strings.HasSuffix(pat, "/**"):
			dir := strings.TrimSuffix(pat, "/**")
			if p == dir || strings.HasPrefix(p, dir+"/") {
				return true
			}
		case strings.Contains(pat, "/"):
			if ok, _ := path.Match(pat, p); ok {
				return true
			}
		default:
			if ok, _ := path.Match(pat, base); ok {
				return true
			}
		}
	}
	return false
}

// input implements plugin.Input with lazy materialization of the content.
type input struct {
	v    *visitor
	tree fs.FS
	fi   plugin.FileInfo

	once    sync.Once
	ra      io.ReaderAt
	size    int64
	raErr   error
	closers []func()

	archOnce sync.Once
	arch     fs.FS
	archErr  error
}

func (in *input) File() plugin.FileInfo { return in.fi }
func (in *input) Tree() fs.FS           { return in.tree }

func (in *input) Open() (io.ReadCloser, error) {
	f, err := in.tree.Open(in.fi.Path)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// ReaderAt returns the file itself when the tree provides random access (files on disk),
// otherwise a buffered copy, counted in the decompression budget.
func (in *input) ReaderAt() (io.ReaderAt, int64, error) {
	in.once.Do(func() { in.ra, in.size, in.raErr = in.materialize() })
	return in.ra, in.size, in.raErr
}

func (in *input) materialize() (io.ReaderAt, int64, error) {
	f, err := in.tree.Open(in.fi.Path)
	if err != nil {
		return nil, 0, err
	}
	if osf, ok := f.(*os.File); ok {
		in.closers = append(in.closers, func() { osf.Close() })
		return osf, in.fi.Size, nil
	}
	defer f.Close()
	if in.fi.Depth > 0 && in.fi.Size > int64(in.v.cfg.MaxNestedSize) {
		return nil, 0, fmt.Errorf("nested file of %d bytes, over max_nested_size", in.fi.Size)
	}
	budget := int64(in.v.cfg.MaxTotalBytes) - in.v.nestedBytes.Load()
	if budget <= 0 {
		in.v.totalWarn.Do(func() {
			in.v.scan.Warn("", in.fi.Location, "max_total_bytes reached: the remaining nested files are not read")
		})
		return nil, 0, errors.New("max_total_bytes reached")
	}
	limit := min(int64(in.v.cfg.MaxNestedSize), budget)
	over := func() error {
		if budget < int64(in.v.cfg.MaxNestedSize) {
			return errors.New("max_total_bytes reached: nested file not read")
		}
		return errors.New("nested file over max_nested_size once decompressed")
	}
	if in.fi.Size <= memLimit {
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil {
			return nil, 0, err
		}
		if int64(len(b)) > limit {
			return nil, 0, over()
		}
		in.v.nestedBytes.Add(int64(len(b)))
		return bytes.NewReader(b), int64(len(b)), nil
	}
	tmp, err := os.CreateTemp(in.v.tempDir, "chark-*")
	if err != nil {
		return nil, 0, err
	}
	in.closers = append(in.closers, func() { tmp.Close(); os.Remove(tmp.Name()) })
	n, err := io.Copy(tmp, io.LimitReader(f, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if n > limit {
		return nil, 0, over()
	}
	in.v.nestedBytes.Add(n)
	return tmp, n, nil
}

func (in *input) Archive() (fs.FS, error) {
	in.archOnce.Do(func() { in.arch, in.archErr = in.openArchive() })
	return in.arch, in.archErr
}

func (in *input) openArchive() (fs.FS, error) {
	switch in.v.archiveKind(in.fi) {
	case "zip":
		if !in.fi.HasMagic(zipMagic, []byte("PK\x05\x06")) {
			return nil, plugin.ErrNotArchive
		}
		ra, size, err := in.ReaderAt()
		if err != nil {
			return nil, err
		}
		zr, err := zip.NewReader(ra, size)
		if errors.Is(err, zip.ErrInsecurePath) {
			// Entries with unsafe names (absolute, "..") are not reachable through fs.FS.
			in.v.scan.Warn("", in.fi.Location, "archive with unsafe entry names: those entries are ignored")
			err = nil
		}
		if err != nil {
			return nil, err
		}
		return zr, nil
	case "tar", "tgz":
		return in.extractTar()
	}
	return nil, plugin.ErrNotArchive
}

// extractTar extracts regular files into a temporary directory, within the limits.
// Links, devices and unsafe names are ignored.
func (in *input) extractTar() (fs.FS, error) {
	rc, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	var r io.Reader = rc
	if in.v.archiveKind(in.fi) == "tgz" {
		gz, err := gzip.NewReader(rc)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		r = gz
	}
	dir, err := os.MkdirTemp(in.v.tempDir, "chark-tar-*")
	if err != nil {
		return nil, err
	}
	in.closers = append(in.closers, func() { os.RemoveAll(dir) })
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if h.Typeflag != tar.TypeReg || !fs.ValidPath(name) || name == "." {
			continue
		}
		budget := int64(in.v.cfg.MaxTotalBytes) - in.v.nestedBytes.Load()
		if h.Size > budget || h.Size > int64(in.v.cfg.MaxNestedSize) {
			in.v.scan.Warn("", in.fi.Location+model.LocationSep+name, "tar entry over the size limits: skipped")
			continue
		}
		dst := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			continue // duplicate entry: the first one wins
		}
		n, err := io.Copy(out, io.LimitReader(tr, h.Size))
		out.Close()
		if err != nil {
			return nil, err
		}
		in.v.nestedBytes.Add(n)
	}
	return os.DirFS(dir), nil
}

func (in *input) cleanup() {
	for i := len(in.closers) - 1; i >= 0; i-- {
		in.closers[i]()
	}
}
