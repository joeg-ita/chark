// chark-plugin-composer is an example of a plugin in a program of its own: it finds the PHP
// packages in composer.lock. See the README of chark, "External plugins".
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/external"
)

func main() { external.Serve(factory) }

type config struct {
	// IncludeDev lists also the packages used only for the development.
	IncludeDev bool `yaml:"include_dev"`
}

func factory(cfg map[string]any, logger *slog.Logger) (plugin.Plugin, error) {
	c := cataloger{cfg: config{IncludeDev: true}, logger: logger}
	return &c, plugin.DecodeConfig(cfg, &c.cfg)
}

type cataloger struct {
	cfg    config
	logger *slog.Logger
}

// Name is the one that the configuration must have.
func (*cataloger) Name() string { return "composer" }

// Offline tells that the plugin never uses the network.
func (*cataloger) Offline() bool { return true }

func (*cataloger) Match(f plugin.FileInfo) bool { return f.Name() == "composer.lock" }

type lockPackage struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	License []string `json:"license"`
}

func (c *cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, 64<<20)
	if err != nil {
		return nil, err
	}
	var lock struct {
		Packages []lockPackage `json:"packages"`
		Dev      []lockPackage `json:"packages-dev"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, fmt.Errorf("composer.lock: %w", err)
	}
	c.logger.Debug("composer.lock read", "packages", len(lock.Packages))
	out := &model.Partial{}
	add := func(p lockPackage, scope string) {
		id, err := packageurl.FromString("pkg:composer/" + p.Name + "@" + p.Version)
		if err != nil || p.Name == "" {
			return
		}
		out.AddComponent(&model.Component{
			Type: model.TypeLibrary, Ecosystem: "composer", Group: id.Namespace, Name: id.Name,
			Version: p.Version, PURL: id.ToString(), Licenses: p.License, Scope: scope, Locations: []string{in.File().Location}, FoundBy: c.Name(),
			Identified: model.Identification{Method: model.IDManifest, Confidence: 1, Evidence: in.File().Name()},
		})
	}
	for _, p := range lock.Packages {
		add(p, "required")
	}
	if c.cfg.IncludeDev {
		for _, p := range lock.Dev {
			add(p, "excluded")
		}
	}
	return out, nil
}
