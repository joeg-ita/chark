package engine

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// The result of the analyzers must not depend on which file was read first.
func TestAnalyzersSeeAnOrder(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a.lib", "b.lib"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	second := make(chan struct{})
	slow := fakeCataloger{"slow", ".lib", func(in plugin.Input) (*model.Partial, error) {
		n := in.File().Name()
		if n == "a.lib" {
			<-second // always found last
		} else {
			defer close(second)
		}
		p := &model.Partial{}
		p.AddComponent(&model.Component{Type: model.TypeLibrary, Name: n, Locations: []string{in.File().Location}, FoundBy: "slow"})
		return p, nil
	}}
	var seen []string
	look := funcAnalyzer{fakeAnalyzer{name: "look"}, func(s *model.Scan) error {
		for _, c := range s.Components {
			if c.FoundBy == "slow" {
				seen = append(seen, c.Name)
			}
		}
		return nil
	}}
	if _, err := newEngine(t, func(c *config.Scan) { c.Parallelism = 2 }, slow, look).Run(context.Background(), Options{Target: dir}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seen, []string{"a.lib", "b.lib"}) {
		t.Errorf("order: %v", seen)
	}
}
