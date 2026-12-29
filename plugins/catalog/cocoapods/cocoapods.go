// Package cocoapods catalogs the libraries of the applications for Apple systems in Podfile.lock.
package cocoapods

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "cocoapods"

const maxSize = 16 << 20

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string                 { return Name }
func (cataloger) Offline() bool                { return true }
func (cataloger) Match(f plugin.FileInfo) bool { return f.Name() == "Podfile.lock" }

// podRe is "Name/Part (1.2.3)".
var podRe = regexp.MustCompile(`^(\S+) \(([^\s()]+)\)$`)

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	var l struct {
		Pods     []yaml.Node               `yaml:"PODS"` // a text, or a map from it to what it needs
		External map[string]map[string]any `yaml:"EXTERNAL SOURCES"`
	}
	if err := yaml.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing Podfile.lock: %w", err)
	}
	f := in.File()
	part := &model.Partial{}
	seen := map[string]bool{}
	for _, n := range l.Pods {
		text := n.Value
		if n.Kind == yaml.MappingNode && len(n.Content) > 0 {
			text = n.Content[0].Value
		}
		m := podRe.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		name, _, _ := strings.Cut(m[1], "/") // the parts of a library have its version
		if seen[name] || l.External[name][":path"] != nil || l.External[name]["path"] != nil {
			continue // a directory of the project, or of a plugin of Flutter
		}
		seen[name] = true
		part.AddComponent(&model.Component{
			Type: model.TypeLibrary, Ecosystem: "cocoapods", Name: name, Version: m[2],
			PURL:      packageurl.NewPackageURL(packageurl.TypeCocoapods, "", name, m[2], nil, "").ToString(),
			Locations: []string{f.Location}, FoundBy: Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: f.Name()},
		})
	}
	return part, nil
}
