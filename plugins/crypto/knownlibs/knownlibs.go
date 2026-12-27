// Package knownlibs links the libraries that implement cryptography to the algorithms that
// their version offers. That a library offers an algorithm does not say that it is used.
package knownlibs

import (
	"context"
	"log/slog"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/versions"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "crypto-libraries"

// Factory creates the analyzer.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return analyzer{}, nil
}

type analyzer struct{}

func (analyzer) Name() string       { return Name }
func (analyzer) Offline() bool      { return true }
func (analyzer) Requires() []string { return []string{"components"} }
func (analyzer) Provides() []string { return []string{"crypto-providers"} }

func (analyzer) Analyze(_ context.Context, s *model.Scan) error {
	p := &model.Partial{}
	for _, c := range s.Components {
		if c.Ecosystem == "golang" { // what is really in the binary comes from its symbols
			continue
		}
		for _, a := range kb.Library(c.Ecosystem, c.Group, c.Name, c.Version, versions.Compare) {
			p.Relate(c.ID, p.AddAsset(a.Asset()).ID, model.RelProvides)
		}
	}
	s.Merge(p)
	return nil
}
