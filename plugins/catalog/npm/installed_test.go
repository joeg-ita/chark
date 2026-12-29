package npm

import (
	"context"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func read(t *testing.T, name, content string, siblings ...string) ([]string, *model.Partial, error) {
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
	c := p.(plugin.Cataloger)
	if !c.Match(in.File()) {
		t.Fatalf("%s does not match", name)
	}
	part, err := c.Catalog(context.Background(), in)
	var purls []string
	if part != nil {
		for _, x := range part.Components {
			purls = append(purls, strings.TrimSpace(x.PURL+" "+x.Scope))
		}
	}
	return purls, part, err
}

func same(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func TestManifestWithoutLock(t *testing.T) {
	const m = `{"name": "web", "version": "1.0.0", "dependencies": {"debug": "4.3.1", "ms": "^2.0.0", "alias": "npm:@a/real@=1.2.3", "mine": "file:../x", "w": "workspace:*"},
		"optionalDependencies": {"o": "1.x"}, "devDependencies": {"mocha": "10.0.0"}}`
	got, part, err := read(t, "web/package.json", m)
	same(t, "manifest", got, "pkg:npm/%40a/real@1.2.3 required", "pkg:npm/debug@4.3.1 required", "pkg:npm/ms required", "pkg:npm/o optional", "pkg:npm/mocha@10.0.0 excluded")
	if err == nil || !strings.Contains(err.Error(), "no lock file") || part.Components[2].Properties[locks.Unresolved] != "^2.0.0" {
		t.Errorf("%v %+v", err, part.Components[2])
	}
	for what, siblings := range map[string][]string{
		"with its lock":          {"web/yarn.lock", ""},
		"in a workspace":         {"package-lock.json", "{}", "package.json", `{"workspaces": ["web"]}`},
		"in one of pnpm":         {"pnpm-lock.yaml", "", "pnpm-workspace.yaml", ""},
		"with what it installed": {"web/node_modules/ms/package.json", "{}"},
	} {
		if got, _, err := read(t, "web/package.json", m, siblings...); len(got) > 0 || err != nil {
			t.Errorf("%s: %v, %v", what, got, err)
		}
	}
	if got, _, _ := read(t, "web/package.json", m, "package-lock.json", "{}", "package.json", "{}"); len(got) != 5 {
		t.Errorf("the lock above is of another project: %v", got)
	}
	if got, _, err := read(t, "test/package.json", m); len(got) != 5 || err != nil {
		t.Errorf("a test: %v, %v", got, err)
	}
	if _, _, err := read(t, "package.json", "{"); err == nil {
		t.Error("a damaged file was accepted")
	}
	if got, _, err := read(t, "package.json", `{"name": "x"}`); len(got) != 0 || err != nil {
		t.Errorf("without dependencies: %v, %v", got, err)
	}
}

func TestInstalled(t *testing.T) {
	const m = `{"name": "@a/b", "version": "1.2.3", "license": "MIT"}`
	got, part, err := read(t, "usr/lib/node_modules/@a/b/package.json", m)
	if same(t, "installed", got, "pkg:npm/%40a/b@1.2.3"); err != nil || part.Components[0].Licenses[0] != "MIT" {
		t.Errorf("%v %+v", err, part)
	}
	got, _, _ = read(t, "app/node_modules/x/node_modules/c/package.json", `{"name": "c", "version": "1.0.0", "licenses": [{"type": "ISC"}]}`)
	same(t, "nested", got, "pkg:npm/c@1.0.0")
	for what, siblings := range map[string][]string{"with a lock": {"app/package-lock.json", "{}"}, "in a workspace": {"yarn.lock", "", "package.json", `{"workspaces": ["app"]}`}} {
		if got, _, err := read(t, "app/node_modules/x/package.json", m, siblings...); len(got) > 0 || err != nil {
			t.Errorf("%s: %v, %v", what, got, err)
		}
	}
	if got, _, err := read(t, "app/node_modules/x/package.json", `{"private": true}`); len(got) > 0 || err != nil {
		t.Errorf("without a name: %v, %v", got, err)
	}
	if _, _, err := read(t, "app/node_modules/x/package.json", "{"); err == nil {
		t.Error("a damaged file was accepted")
	}
	for _, p := range []string{"node_modules/x/esm/package.json", "node_modules/.package/package.json", "node_modules/@a/package.json"} {
		if isInstalled(p) {
			t.Errorf("%s is not a package", p)
		}
	}
}

func TestBun(t *testing.T) {
	got, part, err := read(t, "bun.lock", `{
  // written by bun
  "lockfileVersion": 1,
  "workspaces": {"": {"name": "web", "dependencies": {"a": "^1.0.0", "@s/p": "1"}, "devDependencies": {"d": "1", "ts": "5"},},},
  "packages": {
    "a": ["a@1.0.0", "", {"dependencies": {"b": "^2"}, "peerDependencies": {"none": "1"}}, "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="],
    "a/b": ["b@2.0.0", "", {}, "sha512-x"],
    "b": ["b@1.0.0", "", {}, "sha512-x"], /* a comment, with "quotes" */
    "@s/p": ["@s/p@1.0.0", "http://x//y", {"dependencies": {"b": "2"}}, "sha512-x"],
    "@s/p/b": ["b@3.0.0", "", {}, "sha512-x"],
    "d": ["d@1.0.0", "", {"dependencies": {"b": "1"}}, "sha512-x"],
    "mine": ["mine@workspace:packages/mine"],
    "empty": [],
  },
}`)
	if same(t, "bun.lock", got, "pkg:npm/%40s/p@1.0.0", "pkg:npm/b@3.0.0", "pkg:npm/a@1.0.0", "pkg:npm/b@2.0.0", "pkg:npm/b@1.0.0 excluded", "pkg:npm/d@1.0.0 excluded"); err != nil {
		t.Fatal(err)
	}
	if part.Components[2].Hashes["SHA-512"] == "" {
		t.Errorf("%+v", part.Components[2])
	}
	if _, _, err := read(t, "bun.lock", "{"); err == nil {
		t.Error("a damaged file was accepted")
	}
}

func TestDeno(t *testing.T) {
	got, _, err := read(t, "deno.lock", `{"version": "4", "npm": {"chalk@5.3.0": {"integrity": "x"}, "@a/b@1.0.0_react@18.0.0": {}}, "jsr": {"@std/fs@1.0.0": {}, "bad": {}}, "remote": {"https://deno.land/x": "h"}}`)
	if same(t, "deno.lock", got, "pkg:npm/%40a/b@1.0.0", "pkg:npm/chalk@5.3.0", "pkg:jsr/%40std/fs@1.0.0"); err != nil {
		t.Error(err)
	}
	got, _, err = read(t, "deno.lock", `{"version": "3", "packages": {"npm": {"chalk@5.3.0": {}}}}`)
	if same(t, "version 3", got, "pkg:npm/chalk@5.3.0"); err != nil {
		t.Error(err)
	}
	if _, _, err := read(t, "deno.lock", "{"); err == nil {
		t.Error("a damaged file was accepted")
	}
}
