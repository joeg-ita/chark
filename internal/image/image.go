// Package image opens the images of containers, in the archives of "docker save" and of the OCI
// layout or from a registry, and writes the file system that a container would see. Everything
// in them is not trusted.
package image

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/internal/unpack"
	"github.com/joeg-ita/chark/pkg/model"
)

// Errors for the images that are not scanned.
var (
	ErrInvalid  = errors.New("invalid image")
	ErrPlatform = errors.New("the image is not available for the platform")
	ErrMany     = errors.New("the archive has more than one image: save one at a time")
)

// DefaultPlatform is the one chosen if an image has many.
const DefaultPlatform = "linux/amd64"

// maxJSON limits manifests and configurations.
const maxJSON = 8 << 20

// Image is an image whose layers can be read.
type Image struct {
	Ref      string // as in "docker.io/library/alpine:3.20", "" if not known
	Digest   string // of the manifest, "" in the archives that do not have it
	Platform string
	Created  *time.Time
	Labels   map[string]string
	Warnings []string

	layers []func() (io.ReadCloser, error) // the lowest first
	close  func() error
}

// Close releases the files.
func (i *Image) Close() error {
	if i.close == nil {
		return nil
	}
	return i.close()
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
	Platform  *struct {
		OS, Architecture, Variant string
	} `json:"platform"`
	Annotations map[string]string `json:"annotations"`
}

// manifest is an index, if it has Manifests, or the manifest of an image.
type manifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	Manifests     []descriptor `json:"manifests"`
	Config        descriptor   `json:"config"`
	Layers        []descriptor `json:"layers"`
}

var (
	digestPattern   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	platformPattern = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9_]+(/[a-z0-9.]+)?$`)
)

// CheckPlatform validates os/architecture[/variant]; "" is the default one.
func CheckPlatform(p string) error {
	if p != "" && !platformPattern.MatchString(p) {
		return fmt.Errorf("%w: %q is not like linux/arm64", ErrPlatform, p)
	}
	return nil
}

func parseManifest(b []byte) (m manifest, err error) {
	if err := json.Unmarshal(b, &m); err != nil {
		return m, fmt.Errorf("%w: manifest: %w", ErrInvalid, err)
	}
	if m.SchemaVersion != 2 || len(m.Manifests) == 0 && m.Config.Digest == "" {
		return m, fmt.Errorf("%w: manifest of an unsupported version", ErrInvalid)
	}
	for _, d := range slices.Concat(m.Manifests, m.Layers, []descriptor{m.Config}) {
		if d.Digest != "" && !digestPattern.MatchString(d.Digest) || d.Size < 0 {
			return m, fmt.Errorf("%w: digest %.100q", ErrInvalid, d.Digest)
		}
	}
	return m, nil
}

// choose returns the image of an index for a platform. Without a platform it is the default
// one or, if there is only one image, that.
func choose(ds []descriptor, platform string) (descriptor, error) {
	var all []string
	var images []descriptor
	for _, d := range ds {
		if d.Platform != nil && d.Platform.OS == "unknown" { // signatures and the like
			continue
		}
		images = append(images, d)
		if d.Platform == nil {
			continue
		}
		name := d.Platform.OS + "/" + d.Platform.Architecture
		full := name
		if d.Platform.Variant != "" {
			full += "/" + d.Platform.Variant
		}
		if want := orDefault(platform); full == want || name == want {
			return d, nil
		}
		all = append(all, full)
	}
	if len(images) == 1 && (platform == "" || images[0].Platform == nil) {
		return images[0], nil
	}
	if len(all) == 0 && len(images) > 1 {
		return descriptor{}, ErrMany
	}
	return descriptor{}, fmt.Errorf("%w %s: it has %s", ErrPlatform, orDefault(platform), strings.Join(all, ", "))
}

func orDefault(platform string) string {
	if platform == "" {
		return DefaultPlatform
	}
	return platform
}

// configure reads what the configuration says. Not the environment: it may have secrets.
func (i *Image) configure(b []byte) error {
	var c struct {
		OS, Architecture, Variant string
		Created                   *time.Time
		Config                    struct{ Labels map[string]string }
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return fmt.Errorf("%w: configuration: %w", ErrInvalid, err)
	}
	if c.OS != "" {
		i.Platform = c.OS + "/" + c.Architecture
		if c.Variant != "" {
			i.Platform += "/" + c.Variant
		}
	}
	i.Created, i.Labels = c.Created, c.Config.Labels
	return nil
}

// Describe adds to a scan what is known of the image.
func (i *Image) Describe(s *model.Scan) {
	s.Metadata.Target.Source = "image"
	for _, w := range i.Warnings {
		s.Warn("", "", w)
	}
	root := s.Component(s.Metadata.Target.Root)
	if root == nil {
		return
	}
	root.Type, root.Properties = model.TypeContainer, map[string]string{}
	set := func(k, v string) {
		if v = strings.ToValidUTF8(strings.ReplaceAll(v, "\x00", ""), "?"); v != "" {
			root.Properties[k] = v
		}
	}
	set("image.reference", i.Ref)
	set("image.digest", i.Digest)
	set("image.platform", i.Platform)
	if i.Created != nil {
		set("image.created", i.Created.UTC().Format(time.RFC3339))
	}
	for _, k := range []string{"source", "revision", "version", "base.name", "base.digest"} {
		set("image."+k, i.Labels["org.opencontainers.image."+k])
	}
	if r, err := ParseRef(i.Ref); err == nil {
		root.Version = r.Tag
		if i.Digest != "" {
			q := packageurl.Qualifiers{{Key: "repository_url", Value: r.Host + "/" + r.Repository}}
			if r.Tag != "" {
				q = append(q, packageurl.Qualifier{Key: "tag", Value: r.Tag})
			}
			root.PURL = packageurl.NewPackageURL("oci", "", path.Base(r.Repository), i.Digest, q, "").ToString()
		}
	}
}

// Extract writes in dir, which must not exist, the files of the image: those of the highest
// layer that has them, unless a higher one deletes them. Links are not created.
func (i *Image) Extract(ctx context.Context, dir string, maxBytes int64) error {
	d, err := unpack.Open(dir, maxBytes, unpack.MaxFiles)
	if err != nil {
		return err
	}
	defer d.Close()
	// Also what is not written must be decompressed.
	x := &extraction{ctx: ctx, dir: d, left: 2*maxBytes + 1<<20, above: map[string]bool{}, opaque: map[string]bool{}}
	for n, open := range slices.Backward(i.layers) {
		if err := x.layer(open); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("layer %d: %w", n+1, err)
		}
	}
	if x.unnamed > 0 {
		i.Warnings = append(i.Warnings, fmt.Sprintf("files with a name that is not valid, not read: %d", x.unnamed))
	}
	return nil
}

type extraction struct {
	ctx     context.Context
	dir     *unpack.Dir
	left    int64
	unnamed int
	// above has the paths of the higher layers: true for a directory, whose content is joined
	// with that of the lower ones; anything else, or a deletion, hides them.
	above map[string]bool
	// opaque are the directories whose content in the lower layers is hidden.
	opaque map[string]bool
}

func (x *extraction) hidden(p string) bool {
	if _, ok := x.above[p]; ok {
		return true
	}
	for d := path.Dir(p); d != "."; d = path.Dir(d) {
		if isDir, ok := x.above[d]; ok && !isDir || x.opaque[d] {
			return true
		}
	}
	return x.opaque["."]
}

const whiteout = ".wh."

func (x *extraction) layer(open func() (io.ReadCloser, error)) error {
	rc, err := open()
	if err != nil {
		return err
	}
	defer rc.Close()
	r, done, err := decompress(rc)
	if err != nil {
		return err
	}
	defer done()
	tr := tar.NewReader(&budget{x, r})
	here, deleted, opaque := map[string]bool{}, []string{}, []string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading the tar: %w", err)
		}
		name := path.Clean(strings.TrimLeft(strings.TrimPrefix(h.Name, "./"), "/"))
		if name == "." {
			continue
		}
		if !fs.ValidPath(name) {
			x.unnamed++
			continue
		}
		parent, base := path.Dir(name), path.Base(name)
		if hidden, ok := strings.CutPrefix(base, whiteout); ok {
			switch {
			case base == whiteout+whiteout+".opq":
				opaque = append(opaque, parent)
			case hidden != "" && !strings.HasPrefix(hidden, whiteout):
				deleted = append(deleted, path.Join(parent, hidden))
			}
			continue
		}
		for d := parent; d != "."; d = path.Dir(d) {
			if _, ok := here[d]; ok {
				break
			}
			here[d] = true
		}
		again := false
		if isDir, ok := here[name]; ok {
			again = !isDir
		}
		here[name] = h.Typeflag == tar.TypeDir
		if h.Typeflag != tar.TypeReg || x.hidden(name) {
			continue
		}
		if again { // the last one counts
			if err := x.dir.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		if err := x.dir.File(name, h.Mode&0o111 != 0, h.Size, tr); err != nil {
			return err
		}
	}
	for _, p := range deleted {
		if _, ok := here[p]; !ok {
			here[p] = false
		} else { // deleted and made again in the same layer
			opaque = append(opaque, p)
		}
	}
	for p, isDir := range here {
		if above, ok := x.above[p]; !ok {
			x.above[p] = isDir
		} else if above && !isDir {
			opaque = append(opaque, p)
		}
	}
	for _, p := range opaque {
		x.opaque[p] = true
	}
	return nil
}

// budget limits the bytes decompressed and stops with the context.
type budget struct {
	x *extraction
	r io.Reader
}

func (b *budget) Read(p []byte) (int, error) {
	if err := b.x.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := b.r.Read(p)
	if b.x.left -= int64(n); b.x.left < 0 {
		return n, unpack.ErrTooLarge
	}
	return n, err
}

// decompress reads a layer, whatever its media type says.
func decompress(r io.Reader) (io.Reader, func(), error) {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(4) // a short one is not compressed
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(br)
		return gz, func() {}, err
	case bytes.Equal(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		z, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(128<<20))
		if err != nil {
			return nil, nil, err
		}
		return z, z.Close, nil
	}
	return br, func() {}, nil
}

// entry is a file in a tar that can be read in any order.
type entry struct {
	at, size int64
	link     string
}

// archive is a tar with an image.
type archive struct {
	f       *os.File
	entries map[string]entry
}

// Open opens a file with an image. ok is false if it is something else. A compressed one is
// written in tmp.
func Open(ctx context.Context, name, platform, tmp string, maxBytes int64) (img *Image, ok bool, err error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if img == nil {
			f.Close()
		}
	}()
	head := make([]byte, 2)
	_, _ = f.ReadAt(head, 0) // an empty file is not an image
	if bytes.Equal(head, []byte{0x1f, 0x8b}) {
		if !likely(f) {
			return nil, false, nil
		}
		out, err := gunzip(ctx, f, tmp, maxBytes)
		if err != nil {
			return nil, true, err
		}
		f.Close()
		f = out
	}
	a := &archive{f: f, entries: map[string]entry{}}
	if !a.index(ctx) {
		return nil, false, ctx.Err()
	}
	if _, ok := a.entries["manifest.json"]; ok {
		img, err = a.docker()
	} else {
		img, err = a.oci(platform)
	}
	if err != nil {
		return nil, true, err
	}
	img.close = f.Close
	return img, true, nil
}

var layoutNames = regexp.MustCompile(`^(blobs(/.*)?|oci-layout|index\.json|manifest\.json|repositories|[0-9a-f]{64}(/.*|\.json)?)$`)

// likely looks at the first name of a compressed tar, not to read twice the others.
func likely(f *os.File) bool {
	defer func() { _, _ = f.Seek(0, io.SeekStart) }() // a failure shows in the next read
	gz, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	h, err := tar.NewReader(gz).Next()
	return err == nil && layoutNames.MatchString(path.Clean(h.Name))
}

func gunzip(ctx context.Context, f *os.File, tmp string, maxBytes int64) (*os.File, error) {
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	out, err := os.CreateTemp(tmp, "image-*.tar")
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(out, io.LimitReader(ctxReader{ctx, gz}, maxBytes+1))
	if err == nil && n > maxBytes {
		err = unpack.ErrTooLarge
	}
	if err != nil {
		return nil, errors.Join(err, out.Close(), os.Remove(out.Name()))
	}
	return out, nil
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

// index finds the files of the tar, and says whether it is an image.
func (a *archive) index(ctx context.Context) bool {
	if _, err := a.f.Seek(0, io.SeekStart); err != nil {
		return false
	}
	tr := tar.NewReader(a.f) // it skips the contents without reading them
	for ctx.Err() == nil && len(a.entries) < 100_000 {
		h, err := tr.Next()
		if err != nil {
			break // a damaged end is found when reading what is there
		}
		at, err := a.f.Seek(0, io.SeekCurrent)
		if err != nil {
			return false
		}
		switch h.Typeflag {
		case tar.TypeReg:
			a.entries[path.Clean(h.Name)] = entry{at: at, size: h.Size}
		case tar.TypeSymlink: // the old archives have links between equal layers
			a.entries[path.Clean(h.Name)] = entry{link: path.Join(path.Dir(path.Clean(h.Name)), h.Linkname)}
		case tar.TypeLink:
			a.entries[path.Clean(h.Name)] = entry{link: path.Clean(h.Linkname)}
		}
	}
	if _, ok := a.entries["oci-layout"]; ok {
		_, ok = a.entries["index.json"]
		return ok
	}
	b, err := a.read("manifest.json")
	var ms []dockerManifest
	return err == nil && json.Unmarshal(b, &ms) == nil && len(ms) > 0 && ms[0].Config != ""
}

func (a *archive) open(name string) (io.ReadCloser, error) {
	e, ok := a.entries[path.Clean(name)]
	if ok && e.link != "" {
		e, ok = a.entries[e.link]
	}
	if !ok || e.link != "" {
		return nil, fmt.Errorf("%w: it has no %.200q", ErrInvalid, name)
	}
	return io.NopCloser(io.NewSectionReader(a.f, e.at, e.size)), nil
}

func (a *archive) read(name string) ([]byte, error) {
	r, err := a.open(name)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(r, maxJSON+1))
	if err == nil && len(b) > maxJSON {
		err = fmt.Errorf("%w: %.200q is too large", ErrInvalid, name)
	}
	return b, err
}

type dockerManifest struct {
	Config   string
	RepoTags []string
	Layers   []string
}

// docker reads what "docker save" writes.
func (a *archive) docker() (*Image, error) {
	b, err := a.read("manifest.json")
	if err != nil {
		return nil, err
	}
	var ms []dockerManifest
	if err := json.Unmarshal(b, &ms); err != nil {
		return nil, fmt.Errorf("%w: manifest.json: %w", ErrInvalid, err)
	}
	for _, m := range ms {
		if m.Config != ms[0].Config {
			return nil, ErrMany
		}
	}
	img := &Image{}
	if len(ms[0].RepoTags) > 0 {
		if r, err := ParseRef(ms[0].RepoTags[0]); err == nil {
			img.Ref = r.String()
		}
	}
	if b, err = a.read(ms[0].Config); err != nil {
		return nil, err
	}
	if err := img.configure(b); err != nil {
		return nil, err
	}
	for _, l := range ms[0].Layers {
		if _, err := a.open(l); err != nil {
			return nil, err
		}
		img.layers = append(img.layers, func() (io.ReadCloser, error) { return a.open(l) })
	}
	return img, nil
}

func blob(digest string) string { return "blobs/" + strings.Replace(digest, ":", "/", 1) }

// oci reads an archive with the OCI layout.
func (a *archive) oci(platform string) (*Image, error) {
	b, err := a.read("index.json")
	if err != nil {
		return nil, err
	}
	img := &Image{}
	for range 4 { // an index can have others
		m, err := parseManifest(b)
		if err != nil {
			return nil, err
		}
		if len(m.Manifests) > 0 {
			d, err := choose(m.Manifests, platform)
			if err != nil {
				return nil, err
			}
			if r, err := ParseRef(d.Annotations["io.containerd.image.name"]); err == nil && img.Ref == "" {
				img.Ref = r.String()
			}
			img.Digest = d.Digest
			if b, err = a.read(blob(d.Digest)); err != nil {
				return nil, err
			}
			continue
		}
		if b, err = a.read(blob(m.Config.Digest)); err != nil {
			return nil, err
		}
		if err := img.configure(b); err != nil {
			return nil, err
		}
		return img, img.add(m, func(d string) (io.ReadCloser, error) { return a.open(blob(d)) })
	}
	return nil, fmt.Errorf("%w: too many indexes", ErrInvalid)
}

// add sets the layers of a manifest.
func (i *Image) add(m manifest, open func(digest string) (io.ReadCloser, error)) error {
	for _, l := range m.Layers {
		if foreign(l) {
			i.Warnings = append(i.Warnings, "a layer that is not distributed with the image was not read")
			continue
		}
		i.layers = append(i.layers, func() (io.ReadCloser, error) { return open(l.Digest) })
	}
	return nil
}

func foreign(d descriptor) bool {
	return strings.Contains(d.MediaType, "foreign") || strings.Contains(d.MediaType, "nondistributable")
}
