package rust

import (
	"bytes"
	"compress/zlib"
	"context"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func run(t *testing.T, name string, data []byte) (*model.Partial, error) {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil || p.Name() != Name || !plugin.IsOffline(p) {
		t.Fatalf("%v, %v", p, err)
	}
	in := plugintest.NewInput(name, data, nil)
	if !p.(plugin.Cataloger).Match(in.File()) {
		t.Fatalf("%s does not match", name)
	}
	return p.(plugin.Cataloger).Catalog(context.Background(), in)
}

func purls(p *model.Partial) (out []string) {
	if p == nil {
		return nil
	}
	for _, c := range p.Components {
		out = append(out, strings.TrimSpace(c.PURL+" "+c.Scope))
	}
	return out
}

func TestLock(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	part, err := run(t, "app/Cargo.lock", []byte(`version = 4
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["rustls"]

[[package]]
name = "rustls"
version = "0.23.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "`+sum+`"

[[package]]
name = "forked"
version = "1.0.0+x"
source = "git+https://example.com/forked#0123"
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := purls(part); !slices.Equal(got, []string{"pkg:cargo/rustls@0.23.4", "pkg:cargo/forked@1.0.0%2Bx"}) {
		t.Errorf("%v", got)
	}
	if c := part.Components[0]; c.Hashes["SHA-256"] != sum || c.Ecosystem != "cargo" || c.Locations[0] != "app/Cargo.lock" {
		t.Errorf("%+v", c)
	}
	if _, err := run(t, "Cargo.lock", []byte("[[")); err == nil {
		t.Error("damaged file accepted")
	}
}

func TestMatch(t *testing.T) {
	for name, want := range map[string]bool{"a.o": false, "lib.a": false, "app": true} {
		if (cataloger{}).Match(plugin.FileInfo{Path: name, Header: []byte("\x7fELF")}) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	if (cataloger{}).Match(plugin.FileInfo{Path: "script", Header: []byte("#!/bin/sh")}) {
		t.Error("a script")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}

func pack(parts ...any) []byte {
	var b bytes.Buffer
	for _, p := range parts {
		if err := binary.Write(&b, binary.LittleEndian, p); err != nil {
			panic(err)
		}
	}
	return b.Bytes()
}

// elfFile writes a program with one section.
func elfFile(name string, data []byte) []byte {
	names := "\x00" + name + "\x00.shstrtab\x00"
	h := elf.Header64{Type: 2, Machine: uint16(elf.EM_X86_64), Version: 1, Ehsize: 64, Shentsize: 64, Shnum: 4, Shstrndx: 2, Shoff: uint64(64 + len(data) + len(names))}
	copy(h.Ident[:], "\x7fELF\x02\x01\x01")
	return pack(h, data, []byte(names), elf.Section64{},
		elf.Section64{Name: 1, Type: uint32(elf.SHT_PROGBITS), Off: 64, Size: uint64(len(data))},
		elf.Section64{Name: uint32(len(name) + 2), Type: uint32(elf.SHT_STRTAB), Off: uint64(64 + len(data)), Size: uint64(len(names))},
		elf.Section64{Type: uint32(elf.SHT_NOBITS), Size: 1 << 40})
}

func peFile(name string, data []byte) []byte {
	dos := make([]byte, 96)
	copy(dos, "MZ")
	dos[0x3c] = 64
	copy(dos[64:], "PE\x00\x00")
	s := pe.SectionHeader32{SizeOfRawData: uint32(len(data)), VirtualSize: uint32(len(data)), PointerToRawData: 128}
	copy(s.Name[:], name)
	out := pack(dos[:68], pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1}, s)
	return append(append(out, make([]byte, 128-len(out))...), data...)
}

func machoFile(name string, data []byte) []byte {
	seg := macho.Segment64{Cmd: macho.LoadCmdSegment64, Len: 72 + 80, Nsect: 1, Filesz: uint64(len(data))}
	s := macho.Section64{Size: uint64(len(data)), Offset: 32 + 72 + 80}
	copy(s.Name[:], name)
	return pack(macho.FileHeader{Magic: macho.Magic64, Cpu: macho.CpuAmd64, Type: macho.TypeExec, Ncmd: 1, Cmdsz: seg.Len}, uint32(0), seg, s, data)
}

func TestAuditable(t *testing.T) {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, _ = zw.Write([]byte(`{"packages":[{"name":"app","version":"0.1.0","source":"local","root":true},{"name":"lib","version":"0.1.0","source":"local"},
		{"name":"cc","version":"1.0.90","source":"crates.io","kind":"build"},{"name":"ring","version":"0.17.8","source":"crates.io","dependencies":[2]}]}`))
	_ = zw.Close()
	for kind, write := range map[string]func(string, []byte) []byte{"elf": elfFile, "pe": peFile, "macho": machoFile} {
		part, err := run(t, "app", write(".dep-v0", z.Bytes()))
		if got := purls(part); err != nil || !slices.Equal(got, []string{"pkg:cargo/cc@1.0.90 excluded", "pkg:cargo/ring@0.17.8"}) {
			t.Errorf("%s: %v, %v", kind, got, err)
		}
	}
	if _, err := run(t, "app", elfFile(".dep-v0", []byte("not zlib"))); err == nil {
		t.Error("damaged list accepted")
	}
	z.Reset()
	zw = zlib.NewWriter(&z)
	_, _ = zw.Write([]byte("[]"))
	_ = zw.Close()
	if _, err := run(t, "app", elfFile(".dep-v0", z.Bytes())); err == nil {
		t.Error("list of another form accepted")
	}
}

func TestMessages(t *testing.T) {
	const src = "registry/src/index.crates.io-1949cf8c6b5b557f/"
	// One path across the pieces in which the section is read.
	data := []byte("/root/.cargo/" + src + "rand-0.8.5/src/lib.rsassertion failed" + src + "rand-0.8.5/src/b.rs" + src + "tracing-core-0.1.36/src/x.rs" +
		"registry/src/github.com-1ecc6299db9ec823/ed25519-dalek-2.0.0-rc.3/src/x.rs registry of nothing")
	data = append(data, bytes.Repeat([]byte{'.'}, chunk+longest-len(data)-20)...)
	data = append(data, src+"time-0.3.36/src/lib.rs"...)
	want := []string{"pkg:cargo/rand@0.8.5", "pkg:cargo/tracing-core@0.1.36", "pkg:cargo/ed25519-dalek@2.0.0-rc.3", "pkg:cargo/time@0.3.36"}
	for name, b := range map[string][]byte{"elf": elfFile(".rodata", data), "macho": machoFile("__const", data)} {
		part, err := run(t, "app", b)
		if got := purls(part); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
		if c := part.Components[0]; c.Identified.Method != model.IDPackage || c.Identified.Confidence >= 0.9 {
			t.Errorf("%+v", c.Identified)
		}
	}
	win := strings.ReplaceAll(`C:\Users\x\.cargo\`+src+"rand-0.8.5/src/lib.rs", "/", `\`)
	if part, err := run(t, "app.exe", peFile(".rdata", []byte(win))); err != nil || !slices.Equal(purls(part), want[:1]) {
		t.Errorf("windows: %v, %v", purls(part), err)
	}
	// A Go program, one without crates, and a file that only looks like a program.
	for _, b := range [][]byte{elfFile(".gopclntab", []byte("x")), elfFile(".rodata", []byte("registry/src/")), []byte("MZ, he said")} {
		if part, err := run(t, "app", b); err != nil || len(purls(part)) != 0 {
			t.Errorf("%v, %v", purls(part), err)
		}
	}
	if _, err := run(t, "app", elfFile(".rodata", data)[:200]); err != nil {
		t.Errorf("cut file: %v", err)
	}
	if err := findCrates(io.MultiReader(strings.NewReader("x"), failing{}), nil); err == nil {
		t.Error("read error lost")
	}
}

type failing struct{}

func (failing) Read([]byte) (int, error) { return 0, os.ErrClosed }
