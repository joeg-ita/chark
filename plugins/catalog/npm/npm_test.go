package npm

import (
	"context"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func catalog(t *testing.T, cfg map[string]any, content string) *model.Partial {
	t.Helper()
	p, err := Factory(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	part, err := p.(plugin.Cataloger).Catalog(context.Background(), plugintest.NewInput("package-lock.json", []byte(content), nil))
	if err != nil {
		t.Fatal(err)
	}
	return part
}

const lockV3 = `{
  "name": "web", "version": "1.0.0", "lockfileVersion": 3,
  "packages": {
    "": {"name": "web", "version": "1.0.0"},
    "node_modules/@babel/core": {"version": "7.23.0", "license": "MIT", "dev": true,
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="},
    "node_modules/lodash": {"version": "4.17.20", "license": "MIT", "dependencies": {"a": "^1.0.0"}, "peerDependencies": {"b": "2"}, "engines": {"node": ">=4"}},
    "node_modules/a/node_modules/lodash": {"version": "4.17.21"},
    "node_modules/linked": {"link": true},
    "packages/workspace": {"version": "0.0.1"}
  }
}`

func TestLockV3(t *testing.T) {
	part := catalog(t, nil, lockV3)
	m := map[string]*model.Component{}
	for _, c := range part.Components {
		m[c.PURL] = c
	}
	if m["pkg:npm/web@1.0.0"] == nil {
		t.Error("project missing")
	}
	babel := m["pkg:npm/%40babel/core@7.23.0"]
	if babel == nil || babel.Scope != "excluded" || babel.Hashes["SHA-512"] == "" {
		t.Errorf("babel = %+v", babel)
	}
	if m["pkg:npm/lodash@4.17.20"] == nil || m["pkg:npm/lodash@4.17.21"] == nil {
		t.Errorf("both lodash versions expected: %v", m)
	}
	if len(part.Components) != 4 {
		t.Errorf("components = %d, want 4", len(part.Components))
	}
	part = catalog(t, map[string]any{"include_dev": false}, lockV3)
	if len(part.Components) != 3 {
		t.Errorf("without dev = %d, want 3", len(part.Components))
	}
}

func TestLockV1(t *testing.T) {
	lock := `{"name": "old", "lockfileVersion": 1, "dependencies": {
	  "express": {"version": "4.17.1", "dependencies": {"debug": {"version": "2.6.9"}}},
	  "ms": {"version": "2.0.0"}}}`
	part := catalog(t, nil, lock)
	names := map[string]string{}
	for _, c := range part.Components {
		names[c.Name] = c.Version
	}
	if names["express"] != "4.17.1" || names["debug"] != "2.6.9" || names["ms"] != "2.0.0" {
		t.Errorf("v1 = %v", names)
	}
}

func TestLicenses(t *testing.T) {
	for raw, want := range map[string]int{`"MIT"`: 1, `{"type":"ISC"}`: 1, `[{"type":"MIT"},{"type":"Apache-2.0"}]`: 2, ``: 0} {
		if got := licenses([]byte(raw)); len(got) != want {
			t.Errorf("licenses(%s) = %v", raw, got)
		}
	}
}
