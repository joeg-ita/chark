package npm

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/internal/srclang"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// lockNames are the files with the versions, in the order of who writes them.
var lockNames = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}

// installedRe is the manifest of a package in node_modules: those of the directories inside a
// package are only settings of its code.
var installedRe = regexp.MustCompile(`(?:^|/)node_modules/(?:@[^/]+/)?[^/@.][^/]*/package\.json$`)

func isInstalled(p string) bool { return installedRe.MatchString(p) }

// packageJSON is the manifest of a package.
type packageJSON struct {
	Name     string            `json:"name"`
	Version  string            `json:"version"`
	License  json.RawMessage   `json:"license"`
	Licenses json.RawMessage   `json:"licenses"` // of old packages
	Deps     map[string]string `json:"dependencies"`
	Dev      map[string]string `json:"devDependencies"`
	Optional map[string]string `json:"optionalDependencies"`
}

// hasLock reports whether the packages of a directory are in a lock file: its own, or that of the
// workspace that it is a part of.
func hasLock(tree fs.FS, dir string) bool {
	if locks.Here(tree, dir, lockNames...) {
		return true
	}
	for dir != "." && dir != "/" {
		dir = path.Dir(dir)
		if !locks.Here(tree, dir, lockNames...) {
			continue
		}
		if locks.Here(tree, dir, "pnpm-workspace.yaml") {
			return true
		}
		if m, err := readManifest(tree, dir); err == nil && len(m.Workspaces) > 0 {
			return true
		}
	}
	return false
}

// catalogInstalled reads the manifest of a package in node_modules, as in an image: there the
// lock file is often missing. With one it is not needed.
func (c *cataloger) catalogInstalled(in plugin.Input, b []byte) (*model.Partial, error) {
	f := in.File()
	const modules = "node_modules/"
	outer := path.Dir(strings.TrimSuffix(f.Path[:strings.Index("/"+f.Path, "/"+modules)]+modules, "/"))
	if srclang.Test(f.Path[:strings.LastIndex(f.Path, modules)]+"x") || hasLock(in.Tree(), outer) {
		return nil, nil
	}
	var p packageJSON
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("parsing package.json: %w", err)
	}
	part := &model.Partial{}
	if p.Name == "" || p.Version == "" {
		return part, nil
	}
	comp := &model.Component{
		Type: model.TypeLibrary, Ecosystem: "npm", Name: p.Name, Version: p.Version, PURL: purl(p.Name, p.Version), Licenses: licenses(p.License),
		Locations: []string{f.Location}, FoundBy: Name,
		Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.95, Evidence: "package.json in node_modules"},
	}
	if comp.Licenses == nil {
		comp.Licenses = licenses(p.Licenses)
	}
	part.AddComponent(comp)
	return part, nil
}

// catalogManifest lists what a project without a lock file asks for. The versions are chosen
// when it is installed: without one a component cannot be compared with the vulnerabilities,
// and the result says so.
func (c *cataloger) catalogManifest(in plugin.Input, b []byte) (*model.Partial, error) {
	f := in.File()
	dir := path.Dir(f.Path)
	if !locks.Ours(f.Path) || hasLock(in.Tree(), dir) {
		return nil, nil
	}
	if st, err := fs.Stat(in.Tree(), path.Join(dir, "node_modules")); err == nil && st.IsDir() {
		return nil, nil // what is installed says more
	}
	var p packageJSON
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("parsing package.json: %w", err)
	}
	part := &model.Partial{}
	add := func(deps map[string]string, scope string) {
		for _, name := range slices.Sorted(maps.Keys(deps)) {
			asked := strings.TrimSpace(deps[name])
			if name == "" || strings.HasPrefix(asked, "workspace:") || strings.HasPrefix(asked, "file:") || strings.HasPrefix(asked, "link:") || strings.HasPrefix(asked, "portal:") {
				continue // a part of the project
			}
			if real, ok := strings.CutPrefix(asked, "npm:"); ok { // another name for it
				name, asked = splitName(real)
			}
			version, confidence := "", 0.4
			if exact := strings.TrimPrefix(asked, "="); semver.IsValid("v"+exact) && strings.Count(exact, ".") >= 2 {
				version, confidence = exact, 0.8
			}
			comp := &model.Component{
				Type: model.TypeLibrary, Ecosystem: "npm", Name: name, Version: version, PURL: purl(name, version), Scope: scope,
				Locations: []string{f.Location}, FoundBy: Name,
				Identified: model.Identification{Method: model.IDManifest, Confidence: confidence, Evidence: f.Name()},
			}
			if version == "" {
				comp.Properties = map[string]string{locks.Unresolved: asked}
			}
			part.AddComponent(comp)
		}
	}
	add(p.Deps, "required")
	add(p.Optional, "optional")
	if c.cfg.IncludeDev {
		add(p.Dev, model.ScopeExcluded)
	}
	return part, locks.Missing(f.Path, len(part.Components))
}
