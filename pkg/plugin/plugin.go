// Package plugin defines the public contract of chark plugins. Teams writing new plugins
// depend only on this package and on pkg/model.
//
// A plugin is a value with a Name that implements one or more kind interfaces: Source,
// Cataloger, CryptoDetector, Feed, Analyzer, Reporter. A single plugin may implement several
// kinds (e.g. a Java plugin that is both a Cataloger and a CryptoDetector). Plugins are
// created by a Factory registered in a Registry, with their configuration from chark-server.yml.
package plugin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"path"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
)

// Kind names, as shown by `chark plugin list`.
const (
	KindSource         = "source"
	KindCataloger      = "cataloger"
	KindCryptoDetector = "crypto-detector"
	KindAnalyzer       = "analyzer"
	KindReporter       = "reporter"
)

// Plugin is the base of every plugin.
type Plugin interface {
	// Name returns the unique name of the plugin (e.g. "java-archive").
	Name() string
}

// Factory creates a plugin from its configuration (plugins.<name> in chark-server.yml, without the
// keys reserved to chark such as "enabled").
type Factory func(cfg map[string]any, logger *slog.Logger) (Plugin, error)

// Info describes a registered factory.
type Info struct {
	Description string
	// DefaultEnabled: the plugin is active unless disabled in the configuration or by the
	// project. Plugins that need the network or are expensive should be false.
	DefaultEnabled bool
}

// Tree is a read-only file tree opened by a Source. Paths are slash-separated and relative
// to the root, as in io/fs.
type Tree interface {
	fs.FS
	io.Closer
}

// Source opens a scan target as a Tree.
type Source interface {
	Plugin
	// Detect reports whether the source can open the target, with a confidence used to
	// choose among several sources (the highest wins).
	Detect(target string) (confidence int, ok bool)
	// Open opens the target. name is a short display name of the target (e.g. the file name).
	Open(ctx context.Context, target string) (tree Tree, name string, err error)
}

// FileInfo describes a file met during the visit.
type FileInfo struct {
	// Path is the slash-separated path inside the current tree.
	Path string
	// Location is the full path from the target, nested archives included
	// ("app.ear!/lib/x.jar"). It is the value to put in model.Component.Locations.
	Location string
	Size     int64
	Mode     fs.FileMode
	// Header holds the first bytes of the file (up to 512), for magic-number checks.
	Header []byte
	// Depth is the archive nesting level (0 = not inside an archive).
	Depth int
}

// Name returns the base name of the file.
func (f FileInfo) Name() string { return path.Base(f.Path) }

// Ext returns the lower-case extension, dot included (".jar").
func (f FileInfo) Ext() string { return strings.ToLower(path.Ext(f.Path)) }

// IsZip reports whether the header is that of a zip, also of one that can be run because a
// script comes before it, such as the jars of Spring Boot and the .pyz of Python. That it is
// really a zip is only known by opening it.
func (f FileInfo) IsZip() bool {
	return f.HasMagic([]byte("PK\x03\x04"), []byte("PK\x05\x06"), []byte("#!"))
}

// HasMagic reports whether the header starts with one of the given prefixes.
func (f FileInfo) HasMagic(prefixes ...[]byte) bool {
	for _, p := range prefixes {
		if bytes.HasPrefix(f.Header, p) {
			return true
		}
	}
	return false
}

// Input is a file handed to a Cataloger or a CryptoDetector. It is valid only during the call.
type Input interface {
	File() FileInfo
	// Tree is the tree containing the file, to read sibling files (e.g. a RECORD next to a
	// METADATA). Paths are relative to the tree, as in FileInfo.Path.
	Tree() fs.FS
	// Open returns the content of the file.
	Open() (io.ReadCloser, error)
	// ReaderAt returns random access to the content. The engine may buffer nested files in
	// memory or in a temporary file to provide it.
	ReaderAt() (io.ReaderAt, int64, error)
	// Archive opens the file as an archive (zip family, tar), if the engine supports it.
	// The returned FS is shared with the engine, which visits it after the plugins.
	Archive() (fs.FS, error)
}

// ErrNotArchive is returned by Input.Archive for a file that is not an archive.
var ErrNotArchive = errors.New("not a supported archive")

// Cataloger finds software components.
type Cataloger interface {
	Plugin
	// Match is called for every file: it must be cheap and must not read the content.
	Match(f FileInfo) bool
	// Catalog extracts the components from a matching file.
	Catalog(ctx context.Context, in Input) (*model.Partial, error)
}

// CryptoDetector finds cryptographic assets.
type CryptoDetector interface {
	Plugin
	Match(f FileInfo) bool
	Detect(ctx context.Context, in Input) (*model.Partial, error)
}

// Analyzer works on the complete graph, after the visit.
type Analyzer interface {
	Plugin
	// Requires and Provides are capability names used to order the analyzers.
	Requires() []string
	Provides() []string
	Analyze(ctx context.Context, s *model.Scan) error
}

// Reporter writes the graph in one or more formats.
type Reporter interface {
	Plugin
	// Formats returns the formats handled, e.g. "cyclonedx-json", "cyclonedx-xml".
	Formats() []string
	Write(ctx context.Context, s *model.Scan, format string, w io.Writer) error
}

// Offliner is an optional interface: the plugin declares it never uses the network. With
// --offline the plugins that do not implement it (or return false) are not activated.
type Offliner interface {
	Offline() bool
}

// Kinds returns the kinds implemented by a plugin.
func Kinds(p Plugin) []string {
	var k []string
	if _, ok := p.(Source); ok {
		k = append(k, KindSource)
	}
	if _, ok := p.(Cataloger); ok {
		k = append(k, KindCataloger)
	}
	if _, ok := p.(CryptoDetector); ok {
		k = append(k, KindCryptoDetector)
	}
	if _, ok := p.(Analyzer); ok {
		k = append(k, KindAnalyzer)
	}
	if _, ok := p.(Reporter); ok {
		k = append(k, KindReporter)
	}
	return k
}

// IsOffline reports whether a plugin declares it does not use the network.
func IsOffline(p Plugin) bool {
	o, ok := p.(Offliner)
	return ok && o.Offline()
}

// DecodeConfig decodes a plugin configuration into out (a pointer to a struct with yaml
// tags). Unknown keys are an error, so typos in chark-server.yml do not go unnoticed.
func DecodeConfig(cfg map[string]any, out any) error {
	if len(cfg) == 0 {
		return nil
	}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	return nil
}

// ReadAll reads the whole input, failing if it is larger than limit bytes.
func ReadAll(in Input, limit int64) ([]byte, error) {
	if s := in.File().Size; s > limit {
		return nil, fmt.Errorf("%s: %d bytes, over the limit of %d", in.File().Location, s, limit)
	}
	rc, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: over the limit of %d bytes", in.File().Location, limit)
	}
	return b, nil
}

// ErrPermanent marks errors a retry cannot fix (used by network plugins such as feeds).
var ErrPermanent = errors.New("permanent plugin error")

type permanentError struct{ err error }

func (e permanentError) Error() string        { return e.err.Error() }
func (e permanentError) Unwrap() error        { return e.err }
func (e permanentError) Is(target error) bool { return target == ErrPermanent }

// Permanent marks err as permanent (errors.Is(err, ErrPermanent)); nil stays nil.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err}
}

// ErrNoContent is returned by a Reporter if the scan has nothing that its format can say.
var ErrNoContent = errors.New("the scan has nothing for this format")
