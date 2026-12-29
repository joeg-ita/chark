package dart

import (
	"context"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func TestLock(t *testing.T) {
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := p.(cataloger)
	in := plugintest.NewInput("app/pubspec.lock", []byte(`packages:
  http:
    dependency: "direct main"
    description:
      name: http
      sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      url: "https://pub.dev"
    source: hosted
    version: "0.13.2"
  lints: {dependency: "direct dev", description: {name: lints}, source: hosted, version: "2.0.0"}
  flutter: {dependency: "direct main", description: flutter, source: sdk, version: "0.0.0"}
  local: {dependency: "direct main", description: {path: "../x"}, source: path, version: "1.0.0"}
  forked: {dependency: transitive, description: {url: "https://example.com/x.git", resolved-ref: abc}, source: git, version: "1.0.0"}
`), nil)
	if !c.Match(in.File()) || c.Match(plugintest.NewInput("pubspec.yaml", nil, nil).File()) || c.Name() != Name || !c.Offline() {
		t.Error("match")
	}
	part, err := c.Catalog(context.Background(), in)
	if err != nil || len(part.Components) != 3 {
		t.Fatalf("%+v, %v", part, err)
	}
	forked, http, lints := part.Components[0], part.Components[1], part.Components[2]
	if http.PURL != "pkg:pub/http@0.13.2" || http.Scope != "" || http.Hashes["SHA-256"] == "" || lints.Scope != model.ScopeExcluded ||
		forked.PURL != "pkg:pub/forked@1.0.0?vcs_url=git%2Bhttps:%2F%2Fexample.com%2Fx.git%40abc" {
		t.Errorf("%+v %+v %+v", http, lints, forked)
	}
	if _, err := c.Catalog(context.Background(), plugintest.NewInput("pubspec.lock", []byte("packages: ["), nil)); err == nil {
		t.Error("a damaged file was accepted")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("an unknown option was accepted")
	}
}
