package gobin

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/plugin"
)

// The test itself is a Go binary.
func TestFunctions(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	names, complete := Functions(f)
	if !complete || !slices.Contains(names, "github.com/joeg-ita/chark/internal/gobin.TestFunctions") {
		t.Errorf("%d names, complete %v", len(names), complete)
	}
	if names, _ := Functions(strings.NewReader("\x7fELF nothing")); names != nil {
		t.Errorf("found %v", names)
	}
}

func TestMatch(t *testing.T) {
	for name, want := range map[string]bool{"a": true, "a.exe": true, "a.o": false, "a.class": false} {
		if got := Match(plugin.FileInfo{Path: name, Header: []byte("\x7fELF")}); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if Match(plugin.FileInfo{Path: "a", Header: []byte("text")}) {
		t.Error("a text matches")
	}
}

func table(magic byte, words ...uint64) []byte {
	b := []byte{magic, 0xff, 0xff, 0xff, 0, 0, 1, 8}
	for _, w := range words {
		b = binary.LittleEndian.AppendUint64(b, w)
	}
	return append(b, "a.F\x00b.G"...)
}

func TestTables(t *testing.T) {
	for name, c := range map[string]struct {
		in   []byte
		want string
	}{
		"1.20":           {table(0xf1, 0, 0, 0, 48, 55), "a.F b.G"},
		"1.16":           {table(0xfa, 0, 0, 40, 47), "a.F b.G"},
		"out of bounds":  {table(0xf1, 0, 0, 0, 48, 1<<40), ""},
		"older, damaged": {table(0xfb, 1<<40, 1), ""},
	} {
		names, complete := functions(c.in)
		if got := strings.Join(names, " "); got != c.want || complete != (c.want != "") {
			t.Errorf("%s: %q %v, want %q", name, got, complete, c.want)
		}
	}
	for in, want := range map[string]string{"crypto/rsa.(*PrivateKey).Sign": "crypto/rsa", "gopkg.in/x.v3/a.F[go.shape.int]": "gopkg.in/x.v3/a", "main.main": "main", "x": "x"} {
		if got := Package(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// The other formats, stripped.
func TestSystems(t *testing.T) {
	for _, goos := range []string{"windows", "darwin"} {
		t.Run(goos, func(t *testing.T) {
			t.Parallel()
			out := filepath.Join(t.TempDir(), "hello")
			cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", out, "../../plugins/crypto/gosymbols/testdata/hello")
			cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0")
			if msg, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, msg)
			}
			f, err := os.Open(out)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if names, complete := Functions(f); !complete || !slices.Contains(names, "crypto/md5.Sum") {
				t.Errorf("%d names, complete %v", len(names), complete)
			}
		})
	}
}
