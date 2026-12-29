package php

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func run(t *testing.T, cfg map[string]any, name, data string) (*model.Partial, []string, error) {
	t.Helper()
	p, err := Factory(cfg, nil)
	if err != nil || p.Name() != Name || !plugin.IsOffline(p) {
		t.Fatalf("%v, %v", p, err)
	}
	in := plugintest.NewInput(name, []byte(data), nil)
	if !p.(plugin.Cataloger).Match(in.File()) {
		t.Fatalf("%s does not match", name)
	}
	part, err := p.(plugin.Cataloger).Catalog(context.Background(), in)
	var got []string
	if err == nil {
		for _, c := range part.Components {
			got = append(got, strings.TrimSpace(c.PURL+" "+c.Scope))
		}
	}
	return part, got, err
}

const lockFile = `{"_readme": ["x"], "packages": [
	{"name": "Twig/Twig", "version": "v3.18.0", "license": ["BSD-3-Clause"], "require": {"php": ">=8.0"}},
	{"name": "old/one", "version": "1.0", "license": "MIT"},
	{"name": "acme/fork", "version": "dev-main"}, {"name": "invalid"}],
	"packages-dev": [{"name": "phpunit/phpunit", "version": "10.5.0", "license": []}]}`

func TestLock(t *testing.T) {
	part, got, err := run(t, nil, "web/composer.lock", lockFile)
	want := []string{"pkg:composer/twig/twig@v3.18.0", "pkg:composer/old/one@1.0", "pkg:composer/acme/fork@dev-main", "pkg:composer/phpunit/phpunit@10.5.0 excluded"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v, %v", got, err)
	}
	if c := part.Components[0]; c.Group != "twig" || c.Name != "twig" || !slices.Equal(c.Licenses, []string{"BSD-3-Clause"}) || c.Locations[0] != "web/composer.lock" {
		t.Errorf("%+v", c)
	}
	if l := part.Components[1].Licenses; !slices.Equal(l, []string{"MIT"}) {
		t.Errorf("license %v", l)
	}
	if _, got, _ := run(t, map[string]any{"include_dev": false}, "composer.lock", lockFile); !slices.Equal(got, want[:3]) {
		t.Errorf("without dev: %v", got)
	}
}

func TestInstalled(t *testing.T) {
	for version, doc := range map[string]string{
		"2": `{"packages": [{"name": "a/b", "version": "1.2.3"}, {"name": "c/d", "version": "2.0.0"}], "dev": true, "dev-package-names": ["c/d"]}`,
		"1": ` [{"name": "a/b", "version": "1.2.3"}]`,
	} {
		want := []string{"pkg:composer/a/b@1.2.3", "pkg:composer/c/d@2.0.0 excluded"}
		if version == "1" {
			want = want[:1]
		}
		if _, got, err := run(t, nil, "vendor/composer/installed.json", doc); err != nil || !slices.Equal(got, want) {
			t.Errorf("Composer %s: %v, %v", version, got, err)
		}
	}
}

func TestInvalid(t *testing.T) {
	for name, doc := range map[string]string{"composer.lock": "{", "vendor/composer/installed.json": "[1]"} {
		if _, _, err := run(t, nil, name, doc); err == nil || !strings.Contains(err.Error(), "parsing") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"vendor/a/b/composer.json", "other/installed.json"} {
		if (&cataloger{}).Match(plugin.FileInfo{Path: name}) {
			t.Errorf("%s matches", name)
		}
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
