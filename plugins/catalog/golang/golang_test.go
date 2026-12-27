package golang

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func catalog(t *testing.T, in plugin.Input) *model.Partial {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := p.(plugin.Cataloger)
	if !c.Match(in.File()) {
		t.Fatalf("%s not matched", in.File().Path)
	}
	part, err := c.Catalog(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return part
}

// TestBinary reads the build information of the test binary itself.
func TestBinary(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	part := catalog(t, plugintest.NewInput("bin/golang.test", b, nil))
	var std, main, purlLib *model.Component
	for _, c := range part.Components {
		switch {
		case c.Name == "stdlib":
			std = c
		case c.Type == model.TypeApplication:
			main = c
		case c.Name == "github.com/package-url/packageurl-go":
			purlLib = c
		}
	}
	if std == nil || std.Version != strings.TrimPrefix(runtime.Version(), "go") || std.PURL != "pkg:golang/stdlib@"+std.Version {
		t.Errorf("stdlib = %+v (runtime %s)", std, runtime.Version())
	}
	if main == nil || main.Properties["go:GOOS"] != runtime.GOOS {
		t.Errorf("main = %+v", main)
	}
	if purlLib == nil || purlLib.Version == "" || !strings.HasPrefix(purlLib.PURL, "pkg:golang/github.com/package-url/packageurl-go@v") {
		t.Errorf("packageurl-go dependency = %+v", purlLib)
	}
	deps := 0
	for _, r := range part.Relationships {
		if r.From == main.ID && r.Type == model.RelDependsOn {
			deps++
		}
	}
	if deps != len(part.Components)-1 {
		t.Errorf("dependsOn = %d, want %d", deps, len(part.Components)-1)
	}
}

func TestNotGoBinary(t *testing.T) {
	part := catalog(t, plugintest.NewInput("lib.so", append([]byte("\x7fELF"), make([]byte, 100)...), nil))
	if part != nil && len(part.Components) > 0 {
		t.Errorf("components from a non-Go file: %v", part.Components)
	}
}

func TestClassFileNotMatched(t *testing.T) {
	p, _ := Factory(nil, nil)
	if p.(plugin.Cataloger).Match(plugin.FileInfo{Path: "A.class", Size: 10, Header: []byte{0xca, 0xfe, 0xba, 0xbe}}) {
		t.Error("class file matched as a binary")
	}
}

const gomod = `module example.com/svc

go 1.24

toolchain go1.24.3

require (
	github.com/gin-gonic/gin v1.9.1
	golang.org/x/crypto v0.17.0 // indirect
	example.com/forked v1.0.0
	example.com/local v0.0.0
)

replace example.com/forked => github.com/me/forked v1.0.1
replace example.com/local => ../local
`

func TestGoMod(t *testing.T) {
	part := catalog(t, plugintest.NewInput("go.mod", []byte(gomod), nil))
	m := map[string]*model.Component{}
	for _, c := range part.Components {
		m[c.Name] = c
	}
	if c := m["example.com/svc"]; c == nil || c.Type != model.TypeApplication || c.Properties["go:toolchain"] != "go1.24.3" {
		t.Errorf("main = %+v", c)
	}
	if c := m["golang.org/x/crypto"]; c == nil || c.PURL != "pkg:golang/golang.org/x/crypto@v0.17.0" || c.Properties["go:indirect"] != "true" {
		t.Errorf("x/crypto = %+v", c)
	}
	if c := m["github.com/me/forked"]; c == nil || c.Version != "v1.0.1" || c.Properties["go:replaced"] != "example.com/forked@v1.0.0" {
		t.Errorf("replaced = %+v", c)
	}
	if c := m["../local"]; c == nil || c.PURL != "" || c.Properties["go:replace-local"] != "../local" {
		t.Errorf("local replace = %+v", c)
	}
}

func TestStdlibVersion(t *testing.T) {
	for in, want := range map[string]string{
		"go1.22.3":                "1.22.3",
		"go1.24.0 X:boringcrypto": "1.24.0",
		"devel go1.25-abcdef":     "",
		"go1.21rc2":               "1.21rc2",
	} {
		if got := stdlibVersion(in); got != want {
			t.Errorf("stdlibVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
