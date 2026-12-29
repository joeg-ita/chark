package cpp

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

func TestVcpkgPort(t *testing.T) {
	const doc = `{"name": "zlib", "version-semver": "1.3.1#2", "dependencies": [{"name": "a", "host": true}, "a", {"name": "cmake", "host": true}]}`
	if got, err := asks(t, "ports/zlib/vcpkg.json", doc, "ports/zlib/portfile.cmake", ""); got != "vcpkg/zlib@1.3.1, vcpkg/a, vcpkg/cmake excluded" || err != nil {
		t.Errorf("%s, %v", got, err)
	}
	if got, err := asks(t, "vcpkg.json", doc); got != "vcpkg/a, vcpkg/cmake excluded" || err != nil {
		t.Errorf("the project itself: %s, %v", got, err)
	}
}
