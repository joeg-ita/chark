package cpp

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func run(t *testing.T, name, data string) ([]string, error) {
	t.Helper()
	p, err := Factory(nil, nil)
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
			x := strings.TrimSpace(strings.TrimPrefix(c.PURL, "pkg:") + " " + c.Scope)
			for _, v := range c.Properties {
				x += " " + v
			}
			got = append(got, x)
		}
	}
	return got, err
}

func TestCatalog(t *testing.T) {
	for what, c := range map[string]struct {
		name, data string
		want       []string
	}{
		"Conan 2": {"conan.lock", `{"version": "0.5", "requires": ["zlib/1.3.1#f52e03ae3d251dec704634230cd806a2%1708593606.497", "openssl/3.2.1#x%1", "own/1.0@acme/stable#x"],
			"build_requires": ["cmake/3.28.1#x%1"], "python_requires": ["tools/1.0"]}`,
			[]string{"conan/zlib@1.3.1", "conan/openssl@3.2.1", "conan/acme/own@1.0?channel=stable", "conan/cmake@3.28.1 excluded", "conan/tools@1.0 excluded"}},
		"Conan 1": {"conan.lock", `{"graph_lock": {"nodes": {"0": {"ref": "app/1.0", "path": "conanfile.txt"}, "1": {"ref": "boost/1.83.0#rev", "context": "host"}, "2": {"ref": "ninja/1.11.1", "context": "build"}, "3": {"options": ""}}}, "version": "0.4"}`,
			[]string{"conan/boost@1.83.0", "conan/ninja@1.11.1 excluded"}},
		"conanfile.txt": {"conanfile.txt", "# comment\n[requires]\nzlib/1.2.13 # why\nfmt/[>=10 <11]\nold/1.0@_/_\nnonsense\n\n[tool_requires]\ncmake/3.28.1\n[generators]\nCMakeDeps\n[test_requires]\ngtest/1.14.0\n",
			[]string{"conan/zlib@1.2.13", "conan/fmt >=10 <11", "conan/old@1.0", "conan/cmake@3.28.1 excluded", "conan/gtest@1.14.0 excluded"}},
		"vcpkg": {"vcpkg.json", `{"name": "app", "dependencies": ["fmt", {"name": "openssl", "version>=": "3.0.0"}, {"name": "zlib", "version>=": "1.2"}, {"name": "protobuf", "host": true}, {"features": []}],
			"overrides": [{"name": "zlib", "version": "1.3.1#2"}, {"name": "fmt", "version-semver": "10.1.0", "port-version": 1}], "builtin-baseline": "abc"}`,
			[]string{"vcpkg/fmt@10.1.0", "vcpkg/openssl >=3.0.0", "vcpkg/zlib@1.3.1", "vcpkg/protobuf excluded"}},
		"vcpkg installed": {"vcpkg_installed/vcpkg/status", "Package: zlib\r\nVersion: 1.3.1\r\nPort-Version: 1\r\nArchitecture: x64-linux\r\nDescription: A library\r\n  with: two lines\r\nStatus: install ok installed\r\n\r\n" +
			"Package: curl\nFeature: ssl\nArchitecture: x64-linux\nStatus: install ok installed\n\nPackage: gone\nVersion: 1\nArchitecture: x64-linux\nStatus: install ok installed\n\n" +
			"Package: gone\nVersion: 1\nArchitecture: x64-linux\nStatus: purge ok not-installed\n",
			[]string{"vcpkg/zlib@1.3.1?triplet=x64-linux"}},
	} {
		if got, err := run(t, c.name, c.data); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, %v\nwant %q", what, got, err, c.want)
		}
	}
}

func TestInvalid(t *testing.T) {
	for name, doc := range map[string]string{"conan.lock": "{", "vcpkg.json": `{"dependencies": [1]}`} {
		if _, err := run(t, name, doc); err == nil || !strings.Contains(err.Error(), "parsing "+name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"conanfile.py", "dpkg/status", "CMakeLists.txt"} {
		if (cataloger{}).Match(plugin.FileInfo{Path: name}) {
			t.Errorf("%s matches", name)
		}
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
