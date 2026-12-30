package swiftpm

import (
	"context"
	"testing"

	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func catalog(t *testing.T, text string) map[string]string {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := p.(cataloger)
	in := plugintest.NewInput("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved", []byte(text), nil)
	if !c.Match(in.File()) || c.Match(plugintest.NewInput("Package.swift", nil, nil).File()) || c.Name() != Name || !c.Offline() {
		t.Error("match")
	}
	part, err := c.Catalog(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, c := range part.Components {
		out[c.Group+" "+c.Name+" "+c.Version] = c.PURL
	}
	return out
}

func equal(t *testing.T, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%d components: %v", len(got), got)
	}
	for k, v := range want {
		if p, ok := got[k]; !ok || p != v {
			t.Errorf("%s: %q, want %q", k, p, v)
		}
	}
}

func TestResolved(t *testing.T) {
	equal(t, catalog(t, `{
  "originHash" : "00", "version" : 3,
  "pins" : [
    {"identity": "swift-nio", "kind": "remoteSourceControl", "location": "https://github.com/apple/swift-nio.git", "state": {"revision": "ab", "version": "2.40.0"}},
    {"identity": "jwt-kit", "kind": "remoteSourceControl", "location": "git@GitHub.com:vapor/jwt-kit.git", "state": {"revision": "cd", "version": "5.0.0"}},
    {"identity": "tool", "kind": "remoteSourceControl", "location": "https://user:token@git.example.com:8443/team/sub/tool/", "state": {"branch": "main", "revision": "ef01"}},
    {"identity": "near", "kind": "localSourceControl", "location": "/home/a/near", "state": {"revision": "1", "version": "1.0.0"}},
    {"identity": "mona.LinkedList", "kind": "registry", "location": "", "state": {"version": "1.1.0"}},
    {"identity": "", "kind": "registry", "location": "", "state": {"version": "1.1.0"}}
  ]}`), map[string]string{
		"github.com/apple swift-nio 2.40.0":  "pkg:swift/github.com/apple/swift-nio@2.40.0",
		"github.com/vapor jwt-kit 5.0.0":     "pkg:swift/github.com/vapor/jwt-kit@5.0.0",
		"git.example.com/team/sub tool ef01": "pkg:swift/git.example.com/team/sub/tool@ef01",
		" mona.LinkedList 1.1.0":             "",
	})
	equal(t, catalog(t, `{"object": {"pins": [
    {"package": "BigInt", "repositoryURL": "https://github.com/attaswift/BigInt.git", "state": {"branch": null, "revision": "0e", "version": "5.3.0"}},
    {"package": "Here", "repositoryURL": "file:///srv/here", "state": {"revision": "0e", "version": "1.0.0"}}
  ]}, "version": 1}`), map[string]string{"github.com/attaswift BigInt 5.3.0": "pkg:swift/github.com/attaswift/BigInt@5.3.0", " Here 1.0.0": ""})
}

func TestDamaged(t *testing.T) {
	c := cataloger{}
	if _, err := c.Catalog(context.Background(), plugintest.NewInput("Package.resolved", []byte(`{"pins": [`), nil)); err == nil {
		t.Error("a damaged file was accepted")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("an unknown option was accepted")
	}
	for in, want := range map[string]string{"": "", "x": "", "../x": "", "https://": "", "https://github.com/": "", "https://github.com/a/b?x=1": "", "ssh://git@github.com/a/b.git": "github.com/a/b"} {
		if got := repository(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
