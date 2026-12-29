package rust

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// needs are the tables of the dependencies: a value is a version, or a table.
type needs struct {
	Normal map[string]any `toml:"dependencies"`
	Dev    map[string]any `toml:"dev-dependencies"`
	Build  map[string]any `toml:"build-dependencies"`
}

// Only "=1.2.3" is one version: "1.2.3" accepts also the later ones that are compatible.
var exactRe = regexp.MustCompile(`^=\s*(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?)$`)

// catalogManifest lists what a project without Cargo.lock asks for, as the libraries often are.
func catalogManifest(in plugin.Input) (*model.Partial, error) {
	f := in.File()
	if locks.Covered(in.Tree(), path.Dir(f.Path), []string{"Cargo.lock"}, "Cargo.toml", "[workspace") {
		return nil, nil
	}
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	var m struct {
		needs
		Target    map[string]needs `toml:"target"`
		Workspace needs            `toml:"workspace"`
	}
	if err := toml.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parsing Cargo.toml: %w", err)
	}
	part := &model.Partial{}
	seen := map[string]bool{}
	add := func(deps map[string]any, scope string) {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			asked, _ := deps[name].(string)
			use := scope
			if t, ok := deps[name].(map[string]any); ok {
				if t["path"] != nil || t["workspace"] != nil {
					continue // a part of the project, or listed by the workspace
				}
				asked, _ = t["version"].(string)
				if real, ok := t["package"].(string); ok {
					name = real
				}
				if git, ok := t["git"].(string); ok && asked == "" {
					asked = git
				}
				if t["optional"] == true && use == "required" {
					use = "optional"
				}
			}
			if seen[name] {
				continue // the first use counts: the tables come from the most important
			}
			seen[name] = true
			version, confidence := "", 0.4
			if x := exactRe.FindStringSubmatch(strings.TrimSpace(asked)); x != nil {
				version, confidence = x[1], 0.8
			}
			c := component(f, name, version, model.IDManifest, confidence, "Cargo.toml")
			c.Scope = use
			if version == "" {
				c.Properties = map[string]string{locks.Unresolved: asked}
			}
			part.AddComponent(c)
		}
	}
	all := []needs{m.needs, m.Workspace}
	for _, k := range slices.Sorted(maps.Keys(m.Target)) {
		all = append(all, m.Target[k])
	}
	for _, n := range all {
		add(n.Normal, "required")
	}
	for _, n := range all {
		add(n.Build, model.ScopeExcluded)
		add(n.Dev, model.ScopeExcluded)
	}
	return part, locks.Missing(f.Path, len(part.Components))
}
