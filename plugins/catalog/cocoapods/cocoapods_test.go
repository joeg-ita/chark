package cocoapods

import (
	"context"
	"testing"

	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func TestLock(t *testing.T) {
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := p.(cataloger)
	in := plugintest.NewInput("ios/Podfile.lock", []byte(`PODS:
  - Flutter (1.0.0)
  - Firebase/Core (10.1.0):
    - Firebase/CoreOnly
  - Firebase/CoreOnly (10.1.0)
  - SDWebImage (5.15.5)
  - strange
DEPENDENCIES:
  - Flutter (from `+"`Flutter`"+`)
EXTERNAL SOURCES:
  Flutter:
    :path: Flutter
`), nil)
	if !c.Match(in.File()) || c.Match(plugintest.NewInput("Podfile", nil, nil).File()) || c.Name() != Name || !c.Offline() {
		t.Error("match")
	}
	part, err := c.Catalog(context.Background(), in)
	if err != nil || len(part.Components) != 2 || part.Components[0].PURL != "pkg:cocoapods/Firebase@10.1.0" || part.Components[1].PURL != "pkg:cocoapods/SDWebImage@5.15.5" {
		t.Fatalf("%+v, %v", part, err)
	}
	if _, err := c.Catalog(context.Background(), plugintest.NewInput("Podfile.lock", []byte("PODS: ["), nil)); err == nil {
		t.Error("a damaged file was accepted")
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("an unknown option was accepted")
	}
}
