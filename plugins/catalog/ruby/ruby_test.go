package ruby

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func run(t *testing.T, name string, data []byte) (*model.Partial, []string, error) {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil || p.Name() != Name || !plugin.IsOffline(p) {
		t.Fatalf("%v, %v", p, err)
	}
	in := plugintest.NewInput(name, data, nil)
	if !p.(plugin.Cataloger).Match(in.File()) {
		t.Fatalf("%s does not match", name)
	}
	part, err := p.(plugin.Cataloger).Catalog(context.Background(), in)
	var got []string
	if err == nil {
		for _, c := range part.Components {
			got = append(got, c.PURL)
		}
	}
	return part, got, err
}

func TestLock(t *testing.T) {
	sum := strings.Repeat("0a", 32)
	doc := `GIT
  remote: https://github.com/mastodon/webpush.git
  revision: 9810fb5877495d4f999aac3d4e4cb15c14ca9bff
  specs:
    webpush (1.1.0)
      jwt (~> 3.0)

PATH
  remote: .
  specs:
    mine (0.1.0)

GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.0-x86_64-linux-gnu)
      racc (~> 1.4)
    racc (1.7.3)
    rails (7.1.0.rc1)

PLATFORMS
  x86_64-linux-gnu

DEPENDENCIES
  mine!
  nokogiri

CHECKSUMS
  nokogiri (1.16.0-x86_64-linux-gnu) sha256=` + sum + `
  gone (1.0) sha256=` + sum + `

BUNDLED WITH
   2.5.3
`
	for _, name := range []string{"Gemfile.lock", "gems.locked"} {
		part, got, err := run(t, name, []byte(strings.ReplaceAll(doc, "\n", "\r\n")))
		if err != nil || !slices.Equal(got, []string{"pkg:gem/webpush@1.1.0", "pkg:gem/nokogiri@1.16.0?platform=x86_64-linux-gnu", "pkg:gem/racc@1.7.3", "pkg:gem/rails@7.1.0.rc1"}) {
			t.Fatalf("%v, %v", got, err)
		}
		if c := part.Components[1]; c.Version != "1.16.0" || c.Hashes["SHA-256"] != sum || part.Components[2].Hashes != nil {
			t.Errorf("%+v", c)
		}
	}
}

func TestSpecification(t *testing.T) {
	doc := `# -*- encoding: utf-8 -*-
# stub: date 3.4.1 ruby lib
# stub: ext/date/extconf.rb

Gem::Specification.new do |s|
  s.name = "date".freeze
  s.licenses = ["Ruby".freeze, "BSD-2-Clause".freeze]
end
`
	for _, name := range []string{"gems/3.4.0/specifications/date-3.4.1.gemspec", "gems/3.4.0/specifications/default/date-3.4.1.gemspec"} {
		part, got, err := run(t, name, []byte(doc))
		if err != nil || !slices.Equal(got, []string{"pkg:gem/date@3.4.1"}) || !slices.Equal(part.Components[0].Licenses, []string{"Ruby", "BSD-2-Clause"}) {
			t.Errorf("%v, %v", got, err)
		}
	}
	if _, got, err := run(t, "specifications/x.gemspec", []byte("Gem::Specification.new")); err != nil || got != nil {
		t.Errorf("%v, %v", got, err)
	}
	if (cataloger{}).Match(plugin.FileInfo{Path: "vendor/x/mine.gemspec"}) || (cataloger{}).Match(plugin.FileInfo{Path: "vendor/x/Gemfile"}) {
		t.Error("the manifest of a dependency matches")
	}
}

func gem(name string, content []byte) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, f := range []struct {
		n string
		c []byte
	}{{"checksums.yaml.gz", []byte("x")}, {name, content}} {
		_ = w.WriteHeader(&tar.Header{Name: f.n, Size: int64(len(f.c)), Mode: 0o644})
		_, _ = w.Write(f.c)
	}
	_ = w.Close()
	return b.Bytes()
}

func zipped(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestGem(t *testing.T) {
	const spec = "--- !ruby/object:Gem::Specification\nname: rexml\nversion: !ruby/object:Gem::Version\n  version: 3.2.6\nplatform: java\nlicenses:\n- BSD-2-Clause\n"
	part, got, err := run(t, "cache/rexml-3.2.6.gem", gem("metadata.gz", zipped(spec)))
	if err != nil || !slices.Equal(got, []string{"pkg:gem/rexml@3.2.6?platform=java"}) || !slices.Equal(part.Components[0].Licenses, []string{"BSD-2-Clause"}) {
		t.Fatalf("%v, %v", got, err)
	}
	if _, got, err := run(t, "a.gem", gem("metadata.gz", zipped("a: 1"))); err != nil || got != nil {
		t.Errorf("without a name: %v, %v", got, err)
	}
	for what, b := range map[string][]byte{
		"not a tar": bytes.Repeat([]byte("x"), 1024), "no metadata": gem("data.tar.gz", nil), "not gzip": gem("metadata.gz", []byte("x")),
		"cut": gem("metadata.gz", zipped(spec)[:30]), "not YAML": gem("metadata.gz", zipped("a: [")), "too large": gem("metadata.gz", zipped(strings.Repeat("a", maxSize+1))),
	} {
		if _, _, err := run(t, "a.gem", b); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
