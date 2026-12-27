package gosymbols

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func detect(t *testing.T, name string, b []byte) *model.Partial {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := p.(plugin.CryptoDetector)
	in := plugintest.NewInput(name, b, nil)
	if !d.Match(in.File()) {
		t.Fatalf("%s not matched", name)
	}
	part, err := d.Detect(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return part
}

func names(p *model.Partial) (out []string) {
	for _, a := range p.CryptoAssets {
		if !slices.Contains(out, a.Name) {
			out = append(out, a.Name)
		}
	}
	return out
}

// The binaries are stripped, and small: they are built here, one for each format.
func TestBinaries(t *testing.T) {
	for _, target := range []string{"linux/amd64", "windows/amd64", "darwin/arm64", "linux/386"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			goos, arch, _ := strings.Cut(target, "/")
			out := filepath.Join(t.TempDir(), "hello")
			cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", out, "./testdata/hello")
			cmd.Env = append(os.Environ(), "GOOS="+goos, "GOARCH="+arch, "CGO_ENABLED=0")
			if msg, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, msg)
			}
			b, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			p := detect(t, "hello", b)
			got := names(p)
			if !slices.Contains(got, "AES") || !slices.Contains(got, "MD5") || slices.Contains(got, "RSA-PSS") || slices.Contains(got, "TLS") {
				t.Errorf("found %v", got)
			}
			for _, a := range p.CryptoAssets {
				if e := a.Evidence[0]; a.Name == "MD5" && (!strings.HasPrefix(e.Symbol, "crypto/md5.") || e.Context != "linked in the binary") {
					t.Errorf("evidence: %+v", e)
				}
			}
		})
	}
}

// The test itself is a Go binary with TLS or not, and it is always there.
func TestNotGo(t *testing.T) {
	for _, b := range []string{"\x7fELF nothing", "MZ", "\xcf\xfa\xed\xfe"} {
		if p := detect(t, "x", []byte(b)); p != nil {
			t.Errorf("%q: %+v", b, p)
		}
	}
	for _, name := range []string{"a.o", "a.class"} {
		if (detector{}).Match(plugintest.NewInput(name, []byte("\x7fELF"), nil).File()) {
			t.Errorf("%s matches", name)
		}
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}

func TestAnalyze(t *testing.T) {
	s := model.New()
	mod := func(id, name string) *model.Component {
		return &model.Component{ID: id, Name: name, Ecosystem: "golang", Locations: []string{"bin"}}
	}
	s.Components = []*model.Component{mod("std", "stdlib"), mod("x", "golang.org/x/crypto"), mod("y", "golang.org/x"), {ID: "root", Name: "stdlib", Locations: []string{"bin"}}}
	asset := func(id, symbol, by string) *model.CryptoAsset {
		return &model.CryptoAsset{ID: id, Evidence: []model.Evidence{{Location: "bin", Symbol: symbol, FoundBy: by}}}
	}
	s.CryptoAssets = []*model.CryptoAsset{asset("aes", "crypto/aes.NewCipher", Name), asset("argon", "golang.org/x/crypto/argon2.Key", Name),
		asset("none", "example.org/z.F", Name), asset("vendored", "vendor/golang.org/x/crypto/chacha20.X", Name), asset("other", "crypto/aes.X", "else")}
	if err := (detector{}).Analyze(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range s.Relationships {
		got = append(got, r.From+" "+string(r.Type)+" "+r.To)
	}
	slices.Sort(got)
	if strings.Join(got, ", ") != "std provides aes, std provides vendored, x provides argon" {
		t.Errorf("%v", got)
	}
	if len((detector{}).Requires()) == 0 || len((detector{}).Provides()) == 0 {
		t.Error("order of the analysis not declared")
	}
}
