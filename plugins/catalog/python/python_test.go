package python

import (
	"context"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func catalog(t *testing.T, cfg map[string]any, path, content string) map[string]*model.Component {
	t.Helper()
	p, err := Factory(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := p.(plugin.Cataloger)
	in := plugintest.NewInput(path, []byte(content), nil)
	if !c.Match(in.File()) {
		t.Fatalf("%s not matched", path)
	}
	part, err := c.Catalog(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]*model.Component{}
	for _, c := range part.Components {
		m[c.Name] = c
	}
	return m
}

func TestMetadata(t *testing.T) {
	meta := "Metadata-Version: 2.1\nName: Requests\nVersion: 2.31.0\nLicense: Apache 2.0\nRequires-Dist: urllib3 (<3,>=1.21.1)\nRequires-Dist: idna (<4,>=2.5)\n\nlong description\nName: not-a-header\n"
	m := catalog(t, nil, "site-packages/requests-2.31.0.dist-info/METADATA", meta)
	c := m["requests"]
	if c == nil || c.Version != "2.31.0" || c.PURL != "pkg:pypi/requests@2.31.0" || c.Identified.Method != model.IDMetadata {
		t.Fatalf("requests = %+v", c)
	}
	if len(c.Licenses) != 1 || c.Licenses[0] != "Apache 2.0" {
		t.Errorf("licenses = %v", c.Licenses)
	}
	if len(m) != 1 {
		t.Errorf("components = %d, want 1 (the body is not headers)", len(m))
	}
}

func TestMetadataLicenseClassifier(t *testing.T) {
	meta := "Metadata-Version: 2.1\nName: Foo_Bar\nVersion: 1.0\nLicense: Copyright (c) 2020 someone\n  very long text\nClassifier: License :: OSI Approved :: MIT License\n"
	c := catalog(t, nil, "x/foo_bar-1.0.dist-info/METADATA", meta)["foo-bar"]
	if c == nil || len(c.Licenses) != 1 || c.Licenses[0] != "MIT License" {
		t.Errorf("foo-bar = %+v", c)
	}
}

func TestMetadataOutsideDistInfoNotMatched(t *testing.T) {
	p, _ := Factory(nil, nil)
	if p.(plugin.Cataloger).Match(plugin.FileInfo{Path: "docs/METADATA"}) {
		t.Error("METADATA outside .dist-info matched")
	}
}

func TestRequirements(t *testing.T) {
	req := `# pinned
Django==4.2.7
requests[security] == 2.31.0 ; python_version >= "3.8"
cryptography===41.0.0 \
    --hash=sha256:abc
flask>=2.0
numpy
-r other.txt
-e git+https://github.com/x/y.git#egg=y
pkg @ https://example.com/pkg.whl
`
	m := catalog(t, nil, "requirements.txt", req)
	for name, v := range map[string]string{"django": "4.2.7", "requests": "2.31.0", "cryptography": "41.0.0", "flask": "", "numpy": ""} {
		c := m[name]
		if c == nil || c.Version != v {
			t.Errorf("%s = %+v, want version %q", name, c, v)
		}
	}
	if m["flask"].Properties["python:constraint"] != ">=2.0" {
		t.Errorf("flask constraint = %v", m["flask"].Properties)
	}
	if len(m) != 5 {
		t.Errorf("components = %d, want 5: %v", len(m), m)
	}
	m = catalog(t, map[string]any{"include_unpinned": false}, "requirements-dev.txt", req)
	if len(m) != 3 {
		t.Errorf("pinned only = %d, want 3", len(m))
	}
}

func TestPoetryAndUVLock(t *testing.T) {
	poetry := `[[package]]
name = "certifi"
version = "2023.7.22"
category = "main"

[[package]]
name = "pytest"
version = "7.4.0"
category = "dev"
`
	m := catalog(t, nil, "poetry.lock", poetry)
	if m["certifi"].Version != "2023.7.22" || m["pytest"].Scope != "excluded" {
		t.Errorf("poetry = %+v %+v", m["certifi"], m["pytest"])
	}
	uv := `version = 1
[[package]]
name = "myproj"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "pycryptodome"
version = "3.19.0"
source = { registry = "https://pypi.org/simple" }
`
	m = catalog(t, nil, "uv.lock", uv)
	if len(m) != 1 || m["pycryptodome"].Version != "3.19.0" {
		t.Errorf("uv = %v", m)
	}
}

func TestPipfileLock(t *testing.T) {
	lock := `{"default": {"pyjwt": {"version": "==2.8.0"}}, "develop": {"black": {"version": "==23.1.0"}}}`
	m := catalog(t, nil, "Pipfile.lock", lock)
	if m["pyjwt"].Version != "2.8.0" || m["black"].Scope != "excluded" {
		t.Errorf("pipfile = %+v %+v", m["pyjwt"], m["black"])
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"Foo_Bar": "foo-bar", "zope.interface": "zope-interface", "a--b__c": "a-b-c"} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}
