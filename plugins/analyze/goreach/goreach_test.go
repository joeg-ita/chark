package goreach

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

func create(t *testing.T) *analyzer {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !plugin.IsOffline(p) || p.Name() != Name || !slices.Equal(plugin.Kinds(p), []string{plugin.KindCataloger, plugin.KindAnalyzer}) {
		t.Errorf("%s: %v", p.Name(), plugin.Kinds(p))
	}
	return p.(*analyzer)
}

// A real binary, stripped: the vulnerable functions are there or not.
func TestBinary(t *testing.T) {
	out := filepath.Join(t.TempDir(), "hello")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", out, "./testdata/hello")
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, msg)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	a := create(t)
	in := plugintest.NewInput("hello", data, nil)
	if !a.Match(in.File()) {
		t.Fatal("not matched")
	}
	if p, err := a.Catalog(context.Background(), in); p != nil || err != nil {
		t.Fatalf("%v, %v", p, err)
	}

	imports := func(path string, symbols ...string) []model.VulnImport {
		return []model.VulnImport{{Path: path, Symbols: symbols}}
	}
	for name, c := range map[string]struct {
		component string
		imports   []model.VulnImport
		linked    string // "" for a component that is not affected
	}{
		"function":            {"yaml", imports("gopkg.in/yaml.v3", "Unmarshal", "Marshal"), "gopkg.in/yaml.v3.Unmarshal"},
		"method":              {"yaml", imports("gopkg.in/yaml.v3", "parser.parse"), "gopkg.in/yaml.v3.parser.parse"},
		"function not linked": {"yaml", imports("gopkg.in/yaml.v3", "Marshal", "Encoder.Encode"), ""},
		"package":             {"yaml", imports("gopkg.in/yaml.v3"), "gopkg.in/yaml.v3"},
		"package not linked":  {"yaml", imports("gopkg.in/yaml.v3/other"), ""},
		"standard library":    {"std", imports("encoding/json", "Encoder.Encode"), "encoding/json.Encoder.Encode"},
		"not the server":      {"std", imports("net/http", "Server.Serve"), ""},
		"another system":      {"std", []model.VulnImport{{Path: "os", GOOS: []string{"windows"}}}, ""},
		"another processor":   {"std", []model.VulnImport{{Path: "os", GOARCH: []string{"arm64"}}}, ""},
		"this system":         {"std", []model.VulnImport{{Path: "os", GOOS: []string{"linux"}, GOARCH: []string{"amd64"}}}, "os"},
		// The main package is called "main" in the binary.
		"main module":              {"main", imports("example.org/hello/cmd", "Run"), "unknown"},
		"also declared in a mod":   {"both", imports("gopkg.in/yaml.v3", "Marshal"), "unknown"},
		"found in the binary only": {"both", imports("gopkg.in/yaml.v3", "Unmarshal"), "gopkg.in/yaml.v3.Unmarshal"},
		"no functions known":       {"yaml", nil, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			s := model.New()
			s.Components = []*model.Component{
				{ID: "main", Ecosystem: "golang", Type: model.TypeApplication, Name: "example.org/hello", Locations: []string{"hello"}, Properties: map[string]string{"go:GOOS": "linux", "go:GOARCH": "amd64"}},
				{ID: "yaml", Ecosystem: "golang", Name: "gopkg.in/yaml.v3", Locations: []string{"hello"}},
				{ID: "std", Ecosystem: "golang", Name: "stdlib", Locations: []string{"hello"}},
				{ID: "both", Ecosystem: "golang", Name: "gopkg.in/yaml.v3", Locations: []string{"go.mod", "hello"}},
			}
			s.Vulnerabilities = []*model.Vulnerability{{ID: "CVE-1", Affects: []model.Affected{{Component: c.component, Imports: c.imports}, {Component: "gone", Imports: c.imports}}}}
			if err := a.Analyze(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			x := s.Vulnerabilities[0].Affects[0]
			switch got := strings.Join(x.Linked, " "); {
			case c.linked == "unknown":
				if got != "" || x.Assessment != nil {
					t.Errorf("%+v", x)
				}
			case got != c.linked || x.Dismissed() != (c.linked == ""):
				t.Errorf("linked %q, assessment %+v", got, x.Assessment)
			}
		})
	}
}

func TestNames(t *testing.T) {
	a := create(t)
	b := a.read([]string{"", "go:buildid", "type:.eq.x", "example.org/a%2eb.(*T[go.shape.int]).M", "example.org/a%2eb.F.func1", "example.org/a%2eb.(*T).N-fm"})
	for name, want := range map[string]bool{"example.org/a.b": true, "example.org/a.b.F": true, "example.org/a.b.T.N": true, "example.org/a.b.G": false} {
		if got := a.has(b, name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if !b.thirdParty || a.read([]string{"main.main", "crypto/aes.F"}).thirdParty {
		t.Error("third party")
	}
}

// Names that were changed on purpose prove nothing.
func TestObfuscated(t *testing.T) {
	a := create(t)
	a.binaries["x"] = a.read([]string{"main.main", "aBcD.Ef"})
	s := model.New()
	s.Components = []*model.Component{{ID: "m", Ecosystem: "golang", Name: "example.org/m", Locations: []string{"x"}}}
	s.Vulnerabilities = []*model.Vulnerability{{Affects: []model.Affected{{Component: "m", Imports: []model.VulnImport{{Path: "example.org/m"}}}}}}
	if err := a.Analyze(context.Background(), s); err != nil || s.Vulnerabilities[0].Affects[0].Assessment != nil {
		t.Errorf("%+v, %v", s.Vulnerabilities[0].Affects[0], err)
	}
	if len(a.Requires()) == 0 || len(a.Provides()) == 0 {
		t.Error("order of the analysis not declared")
	}
	if p, err := a.Catalog(context.Background(), plugintest.NewInput("y", []byte("MZ"), nil)); p != nil || err != nil || a.binaries["y"] != nil {
		t.Error("not a Go binary")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
