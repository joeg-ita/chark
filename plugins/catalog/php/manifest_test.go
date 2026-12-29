package php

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
	const doc = `{"require": {"php": ">=8", "ext-json": "*", "Monolog/Monolog": "2.9.1", "a/b": "^1.2"}, "require-dev": {"phpunit/phpunit": "10.0.0"}}`
	got, err := asks(t, "composer.json", doc)
	if got != "composer/monolog/monolog@2.9.1 required, composer/a/b required, composer/phpunit/phpunit@10.0.0 excluded" && got != "composer/a/b required, composer/monolog/monolog@2.9.1 required, composer/phpunit/phpunit@10.0.0 excluded" || err == nil || !strings.Contains(err.Error(), "no lock file") {
		t.Errorf("%s, %v", got, err)
	}
	for _, lock := range []string{"composer.lock", "vendor/composer/installed.json"} {
		if got, err := asks(t, "composer.json", doc, lock, "{}"); got != "" || err != nil {
			t.Errorf("with %s: %s, %v", lock, got, err)
		}
	}
	if _, err := asks(t, "composer.json", "{"); err == nil {
		t.Error("a damaged file was accepted")
	}
}
