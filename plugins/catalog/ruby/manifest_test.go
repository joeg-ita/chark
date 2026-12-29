package ruby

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
	const doc = `source "https://rubygems.org"
# gem "commented"
gem "rails", "7.1.2"
gem 'rack', '~> 3.0', '>= 3.0.8'
gem "local", path: "../local"
gem "pry", group: :development
if ENV["X"]
  gem "extra"
end
group :development, :test do
  gem "rspec", "3.12.0"
  platforms :ruby do
    gem "sqlite3"
  end
end
group :production, :test do
  gem "pg"
end
gem "last"
`
	got, err := asks(t, "Gemfile", doc)
	if want := "gem/rails@7.1.2 required, gem/rack required, gem/pry excluded, gem/extra required, gem/rspec@3.12.0 excluded, gem/sqlite3 excluded, gem/pg required, gem/last required"; got != want || err == nil {
		t.Errorf("%s, %v", got, err)
	}
	got, err = asks(t, "x/x.gemspec", `Gem::Specification.new do |s|
  s.name = "x"
  s.add_runtime_dependency("addressable", "~> 2.4")
  s.add_dependency "rexml", "3.2.6"
  s.add_development_dependency 'rake'
end`)
	if want := "gem/addressable required, gem/rexml@3.2.6 required, gem/rake excluded"; got != want || err == nil {
		t.Errorf("%s, %v", got, err)
	}
	if got, err := asks(t, "x/x.gemspec", `s.add_dependency "rexml"`, "Gemfile.lock", "PATH\n  remote: x\n  specs:\n"); got != "" || err != nil {
		t.Errorf("a part of a project with a lock: %s, %v", got, err)
	}
	if got, err := asks(t, "Gemfile", doc, "Gemfile.lock", ""); got != "" || err != nil {
		t.Errorf("with a lock: %s, %v", got, err)
	}
}
