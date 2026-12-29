package rust

import (
	"context"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

// asks returns the purls and the scopes of what a manifest asks for.
func asks(t *testing.T, name, content string, siblings ...string) (string, error) {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for i := 0; i < len(siblings); i += 2 {
		files[siblings[i]] = []byte(siblings[i+1])
	}
	in := plugintest.NewInput(name, []byte(content), files)
	if !p.(plugin.Cataloger).Match(in.File()) {
		t.Fatalf("%s does not match", name)
	}
	part, err := p.(plugin.Cataloger).Catalog(context.Background(), in)
	var out []string
	if part != nil {
		for _, c := range part.Components {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(c.PURL, "pkg:")+" "+c.Scope))
		}
	}
	return strings.Join(out, ", "), err
}

func TestManifest(t *testing.T) {
	const doc = `[package]
name = "x"
[dependencies]
rustls = "=0.22.3"
rand = "0.8"
alias = {package = "serde", version = "1", optional = true}
mine = {path = "../mine"}
shared = {workspace = true}
fork = {git = "https://example.com/x"}
[build-dependencies]
cc = "1"
rand = "0.8"
[dev-dependencies]
criterion = "=0.5.1"
[target.'cfg(windows)'.dependencies]
winapi = "0.3"
[workspace.dependencies]
shared = "1.2"
`
	got, err := asks(t, "x/Cargo.toml", doc)
	if want := "cargo/serde optional, cargo/fork required, cargo/rand required, cargo/rustls@0.22.3 required, cargo/shared required, cargo/winapi required, cargo/cc excluded, cargo/criterion@0.5.1 excluded"; got != want || err == nil {
		t.Errorf("%s, %v", got, err)
	}
	if got, err := asks(t, "x/Cargo.toml", doc, "Cargo.lock", "", "Cargo.toml", "[workspace]"); got != "" || err != nil {
		t.Errorf("with a lock: %s, %v", got, err)
	}
	if _, err := asks(t, "Cargo.toml", "["); err == nil {
		t.Error("a damaged file was accepted")
	}
}
