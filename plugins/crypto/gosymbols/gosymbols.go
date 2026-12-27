// Package gosymbols finds the cryptography linked in Go binaries, from the names of the
// functions. The names survive stripping, because the runtime needs them, and the linker drops
// the functions that nothing can call: an algorithm that is there can be reached, though maybe
// only through a part of a library that the program never uses, as with the old cipher suites
// of crypto/tls.
package gosymbols

import (
	"bytes"
	"context"
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "go-crypto"

// maxTable limits what is read of a section: a compressed one can be much larger than the file.
const maxTable = 512 << 20

// Factory creates the plugin.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return detector{}, nil
}

type detector struct{}

func (detector) Name() string  { return Name }
func (detector) Offline() bool { return true }

var magics = [][]byte{[]byte("\x7fELF"), []byte("MZ"), {0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe}}

func (detector) Match(f plugin.FileInfo) bool {
	switch f.Ext() {
	case ".class", ".jar", ".o", ".a":
		return false
	}
	return f.HasMagic(magics...)
}

func (detector) Detect(_ context.Context, in plugin.Input) (*model.Partial, error) {
	ra, _, err := in.ReaderAt()
	if err != nil {
		return nil, err
	}
	table := lineTable(ra)
	if table == nil {
		return nil, nil // not a Go binary
	}
	p := &model.Partial{}
	type key struct{ alg, pkg string }
	first := map[key]string{} // one function is enough for each package
	assets := map[string]*model.CryptoAsset{}
	loc := in.File().Location
	add := func(a *model.CryptoAsset, function string) {
		k := key{a.ID, packageOf(function)}
		if old, ok := first[k]; !ok || function < old {
			first[k] = function
		}
		assets[a.ID] = a
	}
	for _, f := range functions(table) {
		public := strings.TrimPrefix(f, "vendor/") // a copy in the standard library
		switch {
		case strings.HasPrefix(f, "crypto/tls.(*Conn)."):
			if a, ok := kb.TLS("TLS"); ok {
				add(a, f)
			}
		case strings.HasPrefix(f, "golang.org/x/crypto/ssh.New"):
			add(kb.SSHProtocol(), f)
		default:
			if a, ok := kb.Go(public); ok {
				add(a.Asset(), f)
			}
		}
	}
	for _, k := range slices.SortedFunc(maps.Keys(first), func(a, b key) int { return strings.Compare(a.alg+a.pkg, b.alg+b.pkg) }) {
		a := *assets[k.alg]
		a.Evidence = []model.Evidence{{Location: loc, Symbol: shorten(first[k]), Context: "linked in the binary", FoundBy: Name}}
		p.AddAsset(&a)
	}
	return p, nil
}

// shorten drops the type arguments, which are long and say nothing here.
func shorten(function string) string {
	if i := strings.IndexByte(function, '['); i > 0 {
		return function[:i]
	}
	return function
}

// packageOf returns the import path of a function: "crypto/rsa" of "crypto/rsa.(*PrivateKey).Sign".
func packageOf(function string) string {
	function = shorten(function)
	slash := strings.LastIndexByte(function, '/')
	if dot := strings.IndexByte(function[slash+1:], '.'); dot >= 0 {
		return function[:slash+1+dot]
	}
	return function
}

// section is a part of the binary where the table can be.
type section struct {
	name string
	open func() io.Reader
}

// lineTable finds the pclntab: by the name of its section, or by its first bytes in PE files
// and in those whose sections were renamed.
func lineTable(ra io.ReaderAt) []byte {
	var sections []section
	if f, err := elf.NewFile(ra); err == nil {
		for _, s := range f.Sections {
			if s.Type == elf.SHT_PROGBITS && s.Flags&elf.SHF_EXECINSTR == 0 {
				sections = append(sections, section{s.Name, func() io.Reader { return s.Open() }})
			}
		}
	} else if f, err := macho.NewFile(ra); err == nil {
		for _, s := range f.Sections {
			sections = append(sections, section{s.Name, func() io.Reader { return s.Open() }})
		}
	} else if f, err := pe.NewFile(ra); err == nil {
		for _, s := range f.Sections {
			if s.Characteristics&pe.IMAGE_SCN_CNT_CODE == 0 {
				sections = append(sections, section{s.Name, func() io.Reader { return s.Open() }})
			}
		}
	}
	read := func(s section) []byte {
		b, err := io.ReadAll(io.LimitReader(s.open(), maxTable))
		if err != nil {
			return nil
		}
		return b
	}
	for _, s := range sections {
		if strings.HasSuffix(s.name, "gopclntab") {
			if b := read(s); header(b) {
				return b
			}
		}
	}
	for _, s := range sections {
		if s.name != ".rdata" && s.name != ".data.rel.ro" {
			continue
		}
		b := read(s)
		for at := 0; ; at += 4 {
			i := bytes.Index(b[at:], []byte{0xff, 0xff, 0xff, 0, 0})
			if i < 0 {
				break
			}
			if at += i - 1; at >= 0 && header(b[at:]) {
				return b[at:]
			}
			at = max(at, 0)
		}
	}
	return nil
}

// header reports whether b starts like a pclntab: magic, two zeros, the size of an
// instruction and that of a pointer.
func header(b []byte) bool {
	return len(b) > 64 && b[1] == 0xff && b[2] == 0xff && b[3] == 0xff && b[0] >= 0xf0 && b[4] == 0 && b[5] == 0 &&
		(b[6] == 1 || b[6] == 2 || b[6] == 4) && (b[7] == 4 || b[7] == 8)
}

// functions returns the names in the table. Since Go 1.16 they are in a list of their own,
// with those of the functions that were inlined.
func functions(b []byte) []string {
	word := func(i int) uint64 {
		at := 8 + i*int(b[7])
		if b[7] == 4 {
			return uint64(binary.LittleEndian.Uint32(b[at:]))
		}
		return binary.LittleEndian.Uint64(b[at:])
	}
	field := 0
	switch b[0] {
	case 0xfa: // Go 1.16
		field = 2
	case 0xf0, 0xf1: // Go 1.18, 1.20
		field = 3
	}
	if field > 0 {
		from, to := word(field), word(field+1)
		if from < to && to <= uint64(len(b)) {
			return strings.Split(string(b[from:to]), "\x00")
		}
		return nil
	}
	t, err := gosym.NewTable(nil, gosym.NewLineTable(b, 0))
	if err != nil {
		return nil
	}
	var out []string
	for _, f := range t.Funcs {
		out = append(out, f.Name)
	}
	return out
}

// Requires implements plugin.Analyzer.
func (detector) Requires() []string { return []string{"components"} }

// Provides implements plugin.Analyzer.
func (detector) Provides() []string { return []string{"crypto-providers"} }

// Analyze links the algorithms of a binary to the module that has their code: only when the
// components are all known.
func (detector) Analyze(_ context.Context, s *model.Scan) error {
	modules := map[string][]*model.Component{} // by location
	for _, c := range s.Components {
		if c.Ecosystem == "golang" && len(c.Locations) > 0 {
			modules[c.Locations[0]] = append(modules[c.Locations[0]], c)
		}
	}
	p := &model.Partial{}
	for _, a := range s.CryptoAssets {
		for _, e := range a.Evidence {
			if e.FoundBy != Name {
				continue
			}
			if c := owner(modules[e.Location], packageOf(e.Symbol)); c != nil {
				p.Relate(c.ID, a.ID, model.RelProvides)
			}
		}
	}
	s.Merge(p)
	return nil
}

func owner(modules []*model.Component, pkg string) *model.Component {
	first, _, _ := strings.Cut(pkg, "/")
	std := !strings.Contains(first, ".")
	var best *model.Component
	for _, c := range modules {
		if std && c.Name == "stdlib" {
			return c
		}
		if (pkg == c.Name || strings.HasPrefix(pkg, c.Name+"/")) && (best == nil || len(c.Name) > len(best.Name)) {
			best = c
		}
	}
	return best
}
