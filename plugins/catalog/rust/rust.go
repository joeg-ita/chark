// Package rust catalogs Rust crates: Cargo.lock (without it, what Cargo.toml asks for), the list that cargo-auditable puts in the
// binaries and, for the others, the crates named in the messages of the program.
package rust

import (
	"bytes"
	"compress/zlib"
	"context"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/pelletier/go-toml/v2"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "rust"

const maxSize = 64 << 20

// ELF, PE and Mach-O.
var binaryMagic = [][]byte{[]byte("\x7fELF"), []byte("MZ"), []byte("\xcf\xfa\xed\xfe"), []byte("\xce\xfa\xed\xfe")}

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string  { return Name }
func (cataloger) Offline() bool { return true }

func (cataloger) Match(f plugin.FileInfo) bool {
	if f.Name() == "Cargo.lock" {
		return true
	}
	if f.Name() == "Cargo.toml" {
		return locks.Ours(f.Path)
	}
	switch f.Ext() {
	case ".class", ".jar", ".o", ".a":
		return false
	}
	return f.HasMagic(binaryMagic...)
}

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	switch in.File().Name() {
	case "Cargo.lock":
	case "Cargo.toml":
		return catalogManifest(in)
	default:
		return catalogBinary(in)
	}
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	var l struct {
		Package []struct {
			Name     string `toml:"name"`
			Version  string `toml:"version"`
			Source   string `toml:"source"`
			Checksum string `toml:"checksum"`
		} `toml:"package"`
	}
	if err := toml.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing Cargo.lock: %w", err)
	}
	part := &model.Partial{}
	for _, p := range l.Package {
		if p.Name == "" || p.Source == "" {
			continue // the crates of the project itself
		}
		c := component(in.File(), p.Name, p.Version, model.IDMetadata, 0.9, "Cargo.lock")
		if len(p.Checksum) == 64 {
			c.Hashes = map[string]string{"SHA-256": p.Checksum}
		}
		part.AddComponent(c)
	}
	return part, nil
}

func component(f plugin.FileInfo, name, version, method string, confidence float64, evidence string) *model.Component {
	return &model.Component{
		Type: model.TypeLibrary, Ecosystem: "cargo", Name: name, Version: version,
		PURL:      packageurl.NewPackageURL(packageurl.TypeCargo, "", name, version, nil, "").ToString(),
		Locations: []string{f.Location}, FoundBy: Name,
		Identified: model.Identification{Method: method, Confidence: confidence, Evidence: evidence},
	}
}

// section is a part of a binary.
type section struct {
	name string
	open func() io.Reader
}

// sections returns those of a binary in any of the formats; none if it is damaged.
func sections(r io.ReaderAt) []section {
	var out []section
	if f, err := elf.NewFile(r); err == nil {
		for _, s := range f.Sections {
			if s.Type != elf.SHT_NOBITS {
				out = append(out, section{s.Name, func() io.Reader { return s.Open() }})
			}
		}
	} else if f, err := pe.NewFile(r); err == nil {
		for _, s := range f.Sections {
			out = append(out, section{s.Name, func() io.Reader { return s.Open() }})
		}
	} else if f, err := macho.NewFile(r); err == nil {
		for _, s := range f.Sections {
			out = append(out, section{s.Name, func() io.Reader { return s.Open() }})
		}
	}
	return out
}

func catalogBinary(in plugin.Input) (*model.Partial, error) {
	ra, _, err := in.ReaderAt()
	if err != nil {
		return nil, err
	}
	all := sections(ra)
	for _, s := range all {
		switch s.name {
		case ".dep-v0":
			return catalogAuditable(in.File(), s.open())
		case ".gopclntab", "__gopclntab", ".go.buildinfo", "__go_buildinfo":
			return nil, nil // a Go program, that never has the paths below
		}
	}
	part := &model.Partial{}
	seen := map[string]bool{}
	for _, s := range all {
		switch s.name {
		case ".rodata", ".rdata", ".data.rel.ro", "__const", "__cstring":
			err := findCrates(s.open(), func(name, version string) {
				if id := name + "@" + version; !seen[id] {
					seen[id] = true
					part.AddComponent(component(in.File(), name, version, model.IDPackage, 0.7, "paths in the messages of the program, which do not name every crate"))
				}
			})
			if err != nil {
				return nil, fmt.Errorf("section %s: %w", s.name, err)
			}
		}
	}
	return part, nil
}

// catalogAuditable reads the list of https://github.com/rust-secure-code/cargo-auditable.
func catalogAuditable(f plugin.FileInfo, r io.Reader) (*model.Partial, error) {
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("list of cargo-auditable: %w", err)
	}
	var l struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Source  string `json:"source"`
			Kind    string `json:"kind"`
			Root    bool   `json:"root"`
		} `json:"packages"`
	}
	if err := json.NewDecoder(io.LimitReader(zr, maxSize)).Decode(&l); err != nil {
		return nil, fmt.Errorf("list of cargo-auditable: %w", err)
	}
	part := &model.Partial{}
	for _, p := range l.Packages {
		if p.Name == "" || p.Root || p.Source == "local" {
			continue
		}
		c := component(f, p.Name, p.Version, model.IDMetadata, 0.95, "cargo-auditable")
		if p.Kind == "build" { // it ran in the compilation, it is not in the program
			c.Scope = model.ScopeExcluded
		}
		part.AddComponent(c)
	}
	return part, nil
}

var (
	registry = []byte("registry")
	// The sources of a crate, as in the messages of a panic: registry/src/index.crates.io-…/rand-0.8.5/src/lib.rs
	crateRe = regexp.MustCompile(`^registry[/\\]src[/\\][A-Za-z0-9._-]{1,100}[/\\]([A-Za-z][A-Za-z0-9_-]{0,63}?)-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]{1,40})?(?:\+[0-9A-Za-z.-]{1,60})?)[/\\]`)
)

const (
	chunk   = 1 << 20
	longest = 512 // of a path, until the version
)

// findCrates reads in pieces: the section can be as large as the file.
func findCrates(r io.Reader, found func(name, version string)) error {
	buf := make([]byte, 0, chunk+longest)
	for {
		n, err := io.ReadFull(r, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		last := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !last {
			return err
		}
		end := len(buf) // of the starts to look at
		if !last {
			end -= longest
		}
		for i := 0; i < end; {
			j := bytes.Index(buf[i:], registry)
			if j < 0 || i+j >= end {
				break
			}
			i += j
			if m := crateRe.FindSubmatch(buf[i:min(len(buf), i+longest)]); m != nil {
				found(string(m[1]), strings.TrimRight(string(m[2]), "."))
			}
			i += len(registry)
		}
		if last {
			return nil
		}
		buf = buf[:copy(buf, buf[end:])]
	}
}
