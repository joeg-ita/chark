// Package dart catalogs the packages of Dart and Flutter in pubspec.lock.
package dart

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"github.com/package-url/packageurl-go"
	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "dart"

const maxSize = 16 << 20

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string                 { return Name }
func (cataloger) Offline() bool                { return true }
func (cataloger) Match(f plugin.FileInfo) bool { return f.Name() == "pubspec.lock" }

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	var l struct {
		Packages map[string]struct {
			Dependency  string    `yaml:"dependency"`
			Description yaml.Node `yaml:"description"` // a text for the parts of the SDK
			Source      string    `yaml:"source"`
			Version     string    `yaml:"version"`
		} `yaml:"packages"`
	}
	if err := yaml.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing pubspec.lock: %w", err)
	}
	f := in.File()
	part := &model.Partial{}
	for _, name := range slices.Sorted(maps.Keys(l.Packages)) {
		p := l.Packages[name]
		if p.Source == "path" || p.Source == "sdk" {
			continue // a part of the project, or of Flutter: it has no version of its own
		}
		var from struct {
			URL    string `yaml:"url"`
			SHA256 string `yaml:"sha256"`
			Commit string `yaml:"resolved-ref"`
		}
		_ = p.Description.Decode(&from) // what is not there stays empty
		var q packageurl.Qualifiers
		if p.Source == "git" {
			q = packageurl.Qualifiers{{Key: "vcs_url", Value: "git+" + from.URL + "@" + from.Commit}}
		}
		c := &model.Component{
			Type: model.TypeLibrary, Ecosystem: "pub", Name: name, Version: p.Version,
			PURL:      packageurl.NewPackageURL(packageurl.TypePub, "", name, p.Version, q, "").ToString(),
			Locations: []string{f.Location}, FoundBy: Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: f.Name()},
		}
		if len(from.SHA256) == 64 {
			c.Hashes = map[string]string{"SHA-256": from.SHA256}
		}
		if p.Dependency == "direct dev" {
			c.Scope = model.ScopeExcluded
		}
		part.AddComponent(c)
	}
	return part, nil
}
