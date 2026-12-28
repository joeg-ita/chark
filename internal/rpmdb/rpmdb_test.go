package rpmdb

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
)

// The databases were written by rpm 4.14 (Berkeley DB), 4.14 of SUSE (NDB) and 4.16 (SQLite),
// with the same four packages of Rocky Linux 8.
var databases = []string{"Packages", "Packages.db", "rpmdb.sqlite"}

func load(t testing.TB, name string) []byte {
	t.Helper()
	f, err := os.Open("testdata/" + name + ".gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRead(t *testing.T) {
	for _, name := range databases {
		b := load(t, name)
		ps, err := Read(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		slices.SortFunc(ps, func(a, b Package) int { return strings.Compare(a.Name, b.Name) })
		var got []string
		for _, p := range ps {
			got = append(got, strings.Join([]string{p.Name, p.EVR(), p.Arch, p.License, p.SourceRPM, p.Module, p.Vendor}, "|"))
		}
		want := []string{
			"basesystem|11-5.el8|noarch|Public Domain|basesystem-11-5.el8.src.rpm||Rocky",
			"bzip2-libs|1.0.6-26.el8|x86_64|BSD|bzip2-1.0.6-26.el8.src.rpm||Rocky",
			"openssl-libs|1:1.1.1k-12.el8_9|x86_64|OpenSSL and ASL 2.0|openssl-1.1.1k-12.el8_9.src.rpm||Rocky",
			"perl-App-cpanminus|1.7044-5.module+el8.9.0+1491+19eb7ac4|noarch|GPL+ or Artistic|perl-App-cpanminus-1.7044-5.module+el8.9.0+1491+19eb7ac4.src.rpm|perl-App-cpanminus:1.7044:8090020231016030101:aae07d19|Rocky",
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n%s", name, strings.Join(got, "\n"))
		}
		if !slices.Contains(ps[2].Files, "/usr/lib64/libssl.so.1.1.1k") {
			t.Errorf("%s: files %q", name, ps[2].Files)
		}
	}
}

// A damaged database gives an error, or some packages: never a panic or a loop.
func TestDamaged(t *testing.T) {
	for _, name := range databases {
		good := load(t, name)
		for i := 0; i < len(good); i += 1 + len(good)/700 {
			for _, v := range []byte{0, 1, 0x7f, 0xff} {
				old := good[i]
				good[i] = v
				_, _ = Read(bytes.NewReader(good), int64(len(good)))
				good[i] = old
			}
			_, _ = Read(bytes.NewReader(good[:i]), int64(i))
		}
	}
	for _, b := range []string{"", "x", strings.Repeat("x", 4096), "RpmP" + strings.Repeat("\x00", 100), "SQLite format 3\x00" + strings.Repeat("\x00", 200)} {
		if _, err := Read(strings.NewReader(b), int64(len(b))); err == nil {
			t.Errorf("%.20q accepted", b)
		}
	}
}

func FuzzRead(f *testing.F) {
	for _, name := range databases {
		f.Add(load(f, name))
	}
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = Read(bytes.NewReader(b), int64(len(b))) })
}
