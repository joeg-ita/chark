// Package gobin reads the names of the functions of Go binaries. They survive stripping, because
// the runtime needs them, and the linker drops the functions that nothing can call.
package gobin

import (
	"bytes"
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"io"
	"strings"

	"github.com/joeg-ita/chark/pkg/plugin"
)

// maxTable limits what is read of a section: a compressed one can be much larger than the file.
const maxTable = 512 << 20

var magics = [][]byte{[]byte("\x7fELF"), []byte("MZ"), {0xce, 0xfa, 0xed, 0xfe}, {0xcf, 0xfa, 0xed, 0xfe}}

// Match reports whether a file can be a Go binary.
func Match(f plugin.FileInfo) bool {
	switch f.Ext() {
	case ".class", ".jar", ".o", ".a":
		return false
	}
	return f.HasMagic(magics...)
}

// Functions returns the names of the functions of a binary, nil if it is not one of Go. They are
// complete if those that were inlined everywhere are there too: since Go 1.16.
func Functions(ra io.ReaderAt) (names []string, complete bool) {
	if t := lineTable(ra); t != nil {
		return functions(t)
	}
	return nil, false
}

// Shorten drops the type arguments, which are long and say nothing here.
func Shorten(function string) string {
	if i := strings.IndexByte(function, '['); i > 0 {
		return function[:i]
	}
	return function
}

// Package returns the import path of a function: "crypto/rsa" of "crypto/rsa.(*PrivateKey).Sign".
func Package(function string) string {
	function = Shorten(function)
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
func functions(b []byte) (names []string, complete bool) {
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
			return strings.Split(string(b[from:to]), "\x00"), true
		}
		return nil, false
	}
	t, err := gosym.NewTable(nil, gosym.NewLineTable(b, 0))
	if err != nil {
		return nil, false
	}
	var out []string
	for _, f := range t.Funcs {
		out = append(out, f.Name)
	}
	return out, false
}
