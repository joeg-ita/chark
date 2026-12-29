package ghactions

import (
	"context"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func TestWorkflow(t *testing.T) {
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := p.(cataloger)
	for name, want := range map[string]bool{".github/workflows/ci.yml": true, "x/.github/workflows/ci.yaml": true, "a/action.yml": true, "docker-compose.yml": false, ".github/workflows/x.sh": false, ".github/dependabot.yml": false} {
		if got := c.Match(plugintest.NewInput(name, nil, nil).File()); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	part, err := c.Catalog(context.Background(), plugintest.NewInput(".github/workflows/ci.yml", []byte(`on: push
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: Step-Security/harden-runner@v2.15.0
      - uses: github/codeql-action/init@0123456789012345678901234567890123456789 # v3.1.2
      - uses: a/b@0123456789012345678901234567890123456789
      - uses: ./.github/actions/x
      - uses: docker://alpine:3
      - uses: actions/checkout@v4
      - run: echo uses
        with: {uses: {x: 1}}
  call:
    uses: org/repo/.github/workflows/x.yml@main
`), nil))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"pkg:github/actions/checkout", "pkg:github/step-security/harden-runner@v2.15.0", "pkg:github/github/codeql-action@v3.1.2", "pkg:github/a/b", "pkg:github/org/repo"}
	if len(part.Components) != len(want) {
		t.Fatalf("%+v", part.Components)
	}
	for i, comp := range part.Components {
		if comp.PURL != want[i] || comp.Scope != model.ScopeExcluded || comp.Properties["github:ref"] == "" {
			t.Errorf("%+v, want %s", comp, want[i])
		}
	}
	if _, err := c.Catalog(context.Background(), plugintest.NewInput("action.yml", []byte("a: ["), nil)); err == nil {
		t.Error("a damaged file was accepted")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil || c.Name() != Name || !c.Offline() {
		t.Error("factory")
	}
}
