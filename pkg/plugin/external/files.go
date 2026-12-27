package external

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"path"
	"sync"
	"time"

	goplugin "github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"

	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/external/pluginpb"
)

const (
	// chunkSize is well under the limit of gRPC for a message.
	chunkSize = 1 << 20
	// blockSize is what a random access reads at once: archives are read in small pieces.
	blockSize = 256 << 10
)

// opened is what the other side can read, by its number.
type opened struct {
	tree fs.FS
	in   plugin.Input // nil for the tree of a source

	once    sync.Once
	ra      io.ReaderAt
	size    int64
	raErr   error
	archive func() (fs.FS, error)
}

// files serves the content of what is open on this side.
type files struct {
	pluginpb.UnimplementedFilesServer
	mu   sync.RWMutex
	last uint64
	open map[uint64]*opened
}

func newFiles() *files { return &files{open: map[uint64]*opened{}} }

func (f *files) add(o *opened) uint64 {
	if o.in != nil {
		o.archive = sync.OnceValues(o.in.Archive)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last++
	f.open[f.last] = o
	return f.last
}

func (f *files) remove(id uint64) *opened {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := f.open[id]
	delete(f.open, id)
	return o
}

func (f *files) get(id uint64) (*opened, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if o := f.open[id]; o != nil {
		return o, nil
	}
	return nil, errors.New("read after the end of the call")
}

// fs returns the tree that a path is in.
func (f *files) fs(p *pluginpb.Path) (*opened, fs.FS, error) {
	o, err := f.get(p.Input)
	switch {
	case err != nil:
		return nil, nil, err
	case p.Scope == pluginpb.Scope_SCOPE_TREE:
		return o, o.tree, nil
	case o.in == nil:
		return nil, nil, fs.ErrInvalid
	case p.Scope == pluginpb.Scope_SCOPE_ARCHIVE:
		t, err := o.archive()
		return o, t, err
	}
	return o, nil, nil
}

func entry(i fs.FileInfo) *pluginpb.Entry {
	return &pluginpb.Entry{Name: i.Name(), Size: i.Size(), Mode: uint32(i.Mode()), Modified: i.ModTime().UnixNano()}
}

func (f *files) Stat(_ context.Context, p *pluginpb.Path) (*pluginpb.Entry, error) {
	_, t, err := f.fs(p)
	if err != nil {
		return nil, toStatus(err)
	}
	if t == nil {
		return nil, toStatus(fs.ErrInvalid)
	}
	i, err := fs.Stat(t, p.Path)
	if err != nil {
		return nil, toStatus(err)
	}
	return entry(i), nil
}

func (f *files) List(_ context.Context, p *pluginpb.Path) (*pluginpb.Entries, error) {
	_, t, err := f.fs(p)
	if err != nil {
		return nil, toStatus(err)
	}
	if t == nil {
		return nil, toStatus(fs.ErrInvalid)
	}
	list, err := fs.ReadDir(t, p.Path)
	if err != nil {
		return nil, toStatus(err)
	}
	out := &pluginpb.Entries{}
	for _, d := range list {
		i, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed meanwhile
		}
		if err != nil {
			return nil, toStatus(err)
		}
		out.Entries = append(out.Entries, entry(i))
	}
	return out, nil
}

func (f *files) Read(p *pluginpb.Path, s grpc.ServerStreamingServer[pluginpb.Chunk]) error {
	o, t, err := f.fs(p)
	if err != nil {
		return toStatus(err)
	}
	var r io.ReadCloser
	if t == nil {
		r, err = o.in.Open()
	} else {
		r, err = t.Open(p.Path)
	}
	if err != nil {
		return toStatus(err)
	}
	defer r.Close()
	return toStatus(send(s, r))
}

func send(s grpc.ServerStreamingServer[pluginpb.Chunk], r io.Reader) error {
	for {
		b := make([]byte, chunkSize) // gRPC may still hold the previous one
		n, err := io.ReadFull(r, b)
		if n > 0 {
			if err := s.Send(&pluginpb.Chunk{Data: b[:n]}); err != nil {
				return err
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func (f *files) ReadAt(_ context.Context, q *pluginpb.ReadAtRequest) (*pluginpb.Chunk, error) {
	o, err := f.get(q.Input)
	if err != nil {
		return nil, toStatus(err)
	}
	if o.in == nil || q.Offset < 0 || q.Length < 0 || q.Length > chunkSize {
		return nil, toStatus(fs.ErrInvalid)
	}
	o.once.Do(func() { o.ra, o.size, o.raErr = o.in.ReaderAt() })
	if o.raErr != nil {
		return nil, toStatus(o.raErr)
	}
	b := make([]byte, max(0, min(int64(q.Length), o.size-q.Offset)))
	n, err := o.ra.ReadAt(b, q.Offset)
	if err != nil && err != io.EOF {
		return nil, toStatus(err)
	}
	return &pluginpb.Chunk{Data: b[:n], Size: o.size}, nil
}

// serveFiles offers the files to the other side and returns their number at the broker.
func serveFiles(b *goplugin.GRPCBroker, f *files) uint32 {
	id := b.NextId()
	go b.AcceptAndServe(id, func(opts []grpc.ServerOption) *grpc.Server {
		s := grpc.NewServer(opts...)
		pluginpb.RegisterFilesServer(s, f)
		return s
	})
	return id
}

func dialFiles(b *goplugin.GRPCBroker, id uint32) (*grpc.ClientConn, error) {
	return b.DialWithOptions(id, grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(math.MaxInt32)))
}

// remoteFS is a tree of the other side.
type remoteFS struct {
	ctx   context.Context // of the call that gave the tree
	c     pluginpb.FilesClient
	input uint64
	scope pluginpb.Scope
}

func (r *remoteFS) path(p string) *pluginpb.Path {
	return &pluginpb.Path{Input: r.input, Scope: r.scope, Path: p}
}

func pathError(op, name string, err error) error {
	err = fromStatus(err)
	for _, c := range causes[:3] { // the text already has the path
		if errors.Is(err, c.err) {
			err = c.err
		}
	}
	return &fs.PathError{Op: op, Path: name, Err: err}
}

func (r *remoteFS) Stat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrInvalid}
	}
	e, err := r.c.Stat(r.ctx, r.path(name))
	if err != nil {
		return nil, pathError("stat", name, err)
	}
	return info{e}, nil
}

func (r *remoteFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrInvalid}
	}
	l, err := r.c.List(r.ctx, r.path(name))
	if err != nil {
		return nil, pathError("readdir", name, err)
	}
	out := make([]fs.DirEntry, len(l.Entries))
	for i, e := range l.Entries {
		out[i] = fs.FileInfoToDirEntry(info{e})
	}
	return out, nil
}

func (r *remoteFS) Open(name string) (fs.File, error) {
	i, err := r.Stat(name)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			pe.Op = "open"
		}
		return nil, err
	}
	if i.IsDir() {
		return &remoteDir{fs: r, name: name, info: i}, nil
	}
	return &remoteFile{stream: r.stream(name), info: i}, nil
}

func (r *remoteFS) stream(name string) *stream {
	ctx, cancel := context.WithCancel(r.ctx)
	return &stream{cancel: cancel, start: func() (grpc.ServerStreamingClient[pluginpb.Chunk], error) { return r.c.Read(ctx, r.path(name)) }}
}

type info struct{ e *pluginpb.Entry }

func (i info) Name() string       { return path.Base(i.e.Name) }
func (i info) Size() int64        { return i.e.Size }
func (i info) Mode() fs.FileMode  { return fs.FileMode(i.e.Mode) }
func (i info) ModTime() time.Time { return time.Unix(0, i.e.Modified) }
func (i info) IsDir() bool        { return i.Mode().IsDir() }
func (i info) Sys() any           { return nil }

// stream reads the chunks of a call, which starts with the first read.
type stream struct {
	start  func() (grpc.ServerStreamingClient[pluginpb.Chunk], error)
	cancel func()
	s      grpc.ServerStreamingClient[pluginpb.Chunk]
	rest   []byte
	err    error
}

func (s *stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if s.s == nil && s.err == nil {
		s.s, s.err = s.start()
	}
	for len(s.rest) == 0 {
		if s.err != nil {
			return 0, fromStatus(s.err)
		}
		var c *pluginpb.Chunk
		if c, s.err = s.s.Recv(); s.err == nil {
			s.rest = c.Data
		}
	}
	n := copy(p, s.rest)
	s.rest = s.rest[n:]
	return n, nil
}

func (s *stream) Close() error {
	s.cancel()
	s.rest, s.err = nil, fs.ErrClosed
	return nil
}

type remoteFile struct {
	*stream
	info fs.FileInfo
}

func (f *remoteFile) Stat() (fs.FileInfo, error) { return f.info, nil }

type remoteDir struct {
	fs   *remoteFS
	name string
	info fs.FileInfo
	list []fs.DirEntry
	read bool
}

func (d *remoteDir) Stat() (fs.FileInfo, error) { return d.info, nil }
func (d *remoteDir) Close() error               { return nil }
func (d *remoteDir) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: d.name, Err: errors.New("is a directory")}
}

func (d *remoteDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if !d.read {
		l, err := d.fs.ReadDir(d.name)
		if err != nil {
			return nil, err
		}
		d.list, d.read = l, true
	}
	if n <= 0 {
		n = len(d.list)
	} else if len(d.list) == 0 {
		return nil, io.EOF
	}
	n = min(n, len(d.list))
	out := d.list[:n]
	d.list = d.list[n:]
	return out, nil
}

// remoteInput is a file of the server during a call.
type remoteInput struct {
	ctx  context.Context
	c    pluginpb.FilesClient
	id   uint64
	file plugin.FileInfo
}

func (r *remoteInput) File() plugin.FileInfo { return r.file }

func (r *remoteInput) fs(s pluginpb.Scope) *remoteFS { return &remoteFS{r.ctx, r.c, r.id, s} }

func (r *remoteInput) Tree() fs.FS { return r.fs(pluginpb.Scope_SCOPE_TREE) }

func (r *remoteInput) Open() (io.ReadCloser, error) {
	return r.fs(pluginpb.Scope_SCOPE_FILE).stream(""), nil
}

func (r *remoteInput) Archive() (fs.FS, error) {
	a := r.fs(pluginpb.Scope_SCOPE_ARCHIVE)
	if _, err := a.c.Stat(r.ctx, a.path(".")); err != nil {
		return nil, fromStatus(err)
	}
	return a, nil
}

func (r *remoteInput) ReaderAt() (io.ReaderAt, int64, error) {
	ra := &remoteReaderAt{in: r}
	b, err := ra.block(0)
	if err != nil {
		return nil, 0, err
	}
	ra.data = b
	return ra, ra.size, nil
}

// remoteReaderAt keeps the last block read.
type remoteReaderAt struct {
	in   *remoteInput
	mu   sync.Mutex
	at   int64 // number of the block
	data []byte
	size int64
}

func (r *remoteReaderAt) block(n int64) ([]byte, error) {
	c, err := r.in.c.ReadAt(r.in.ctx, &pluginpb.ReadAtRequest{Input: r.in.id, Offset: n * blockSize, Length: blockSize})
	if err != nil {
		return nil, fromStatus(err)
	}
	r.size = c.Size
	return c.Data, nil
}

func (r *remoteReaderAt) ReadAt(p []byte, off int64) (n int, err error) {
	if off < 0 {
		return 0, fs.ErrInvalid
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for n < len(p) {
		if off >= r.size {
			return n, io.EOF
		}
		if b := off / blockSize; b != r.at {
			d, err := r.block(b)
			if err != nil {
				return n, err
			}
			r.at, r.data = b, d
		}
		in := off % blockSize
		if in >= int64(len(r.data)) {
			return n, io.ErrUnexpectedEOF
		}
		c := copy(p[n:], r.data[in:])
		n += c
		off += int64(c)
	}
	return n, nil
}
