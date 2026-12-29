// Package php catalogs the PHP packages of Composer: those of composer.lock, and those
// installed in vendor (installed.json). Without them, what composer.json asks for.
package php

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "php"

const maxSize = 64 << 20

// Config of the plugin.
type Config struct {
	// IncludeDev lists also the packages of require-dev, with scope "excluded".
	IncludeDev bool `yaml:"include_dev"`
}

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	c := Config{IncludeDev: true}
	if err := plugin.DecodeConfig(cfg, &c); err != nil {
		return nil, err
	}
	return &cataloger{cfg: c}, nil
}

type cataloger struct{ cfg Config }

func (*cataloger) Name() string  { return Name }
func (*cataloger) Offline() bool { return true }

func (*cataloger) Match(f plugin.FileInfo) bool {
	n := f.Name()
	return n == "composer.lock" || n == "composer.json" && locks.Ours(f.Path) || n == "installed.json" && path.Base(path.Dir(f.Path)) == "composer"
}

type pkg struct {
	Name    string          `json:"name"`
	Version string          `json:"version"`
	License json.RawMessage `json:"license"` // a list, or a string in old files
}

type lock struct {
	Packages []pkg    `json:"packages"`
	Dev      []pkg    `json:"packages-dev"`      // composer.lock
	DevNames []string `json:"dev-package-names"` // installed.json
}

func (c *cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	f := in.File()
	if f.Name() == "composer.json" {
		return c.catalogManifest(in, b)
	}
	var l lock
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' { // installed.json of Composer 1
		err = json.Unmarshal(b, &l.Packages)
	} else {
		err = json.Unmarshal(b, &l)
	}
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", f.Name(), err)
	}
	part := &model.Partial{}
	add := func(p pkg, dev bool) {
		vendor, name, ok := strings.Cut(strings.ToLower(p.Name), "/")
		if !ok || name == "" || dev && !c.cfg.IncludeDev {
			return
		}
		comp := &model.Component{
			Type: model.TypeLibrary, Ecosystem: "composer", Group: vendor, Name: name, Version: p.Version,
			PURL:      packageurl.NewPackageURL(packageurl.TypeComposer, vendor, name, p.Version, nil, "").ToString(),
			Licenses:  licenses(p.License),
			Locations: []string{f.Location}, FoundBy: Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: f.Name()},
		}
		if dev {
			comp.Scope = model.ScopeExcluded
		}
		part.AddComponent(comp)
	}
	for _, p := range l.Packages {
		add(p, slices.Contains(l.DevNames, p.Name))
	}
	for _, p := range l.Dev {
		add(p, true)
	}
	return part, nil
}

// catalogManifest lists what a project without a lock file asks for. The versions are chosen when
// it is installed.
func (c *cataloger) catalogManifest(in plugin.Input, b []byte) (*model.Partial, error) {
	f := in.File()
	if locks.Here(in.Tree(), path.Dir(f.Path), "composer.lock", "vendor/composer/installed.json") {
		return nil, nil
	}
	var m struct {
		Require map[string]string `json:"require"`
		Dev     map[string]string `json:"require-dev"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parsing composer.json: %w", err)
	}
	part := &model.Partial{}
	add := func(deps map[string]string, scope string) {
		for _, n := range slices.Sorted(maps.Keys(deps)) {
			vendor, name, ok := strings.Cut(strings.ToLower(n), "/") // the others are PHP and its extensions
			if !ok || name == "" {
				continue
			}
			comp := &model.Component{
				Type: model.TypeLibrary, Ecosystem: "composer", Group: vendor, Name: name, Scope: scope,
				Locations: []string{f.Location}, FoundBy: Name,
				Identified: model.Identification{Method: model.IDManifest, Confidence: 0.4, Evidence: f.Name()},
			}
			if asked := strings.TrimSpace(deps[n]); exactRe.MatchString(asked) {
				comp.Version, comp.Identified.Confidence = asked, 0.8
			} else {
				comp.Properties = map[string]string{locks.Unresolved: asked}
			}
			comp.PURL = packageurl.NewPackageURL(packageurl.TypeComposer, vendor, name, comp.Version, nil, "").ToString()
			part.AddComponent(comp)
		}
	}
	add(m.Require, "required")
	if c.cfg.IncludeDev {
		add(m.Dev, model.ScopeExcluded)
	}
	return part, locks.Missing(f.Path, len(part.Components))
}

var exactRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?$`)

func licenses(raw json.RawMessage) []string {
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list
	}
	var s string
	if json.Unmarshal(raw, &s) == nil && s != "" {
		return []string{s}
	}
	return nil
}
