package npm

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// locked is a package in yarn.lock or pnpm-lock.yaml.
type locked struct {
	key           string
	name, version string
	integrity     string
	optional      bool
	dev           bool
	needs         []string // keys of what it depends on
	local         bool     // a part of the project
}

// partial lists the packages of a lock file.
func (c *cataloger) partial(f plugin.FileInfo, all []*locked) *model.Partial {
	part := &model.Partial{}
	seen := map[string]*model.Component{}
	for _, l := range all {
		if l.local || l.name == "" || l.version == "" || l.dev && !c.cfg.IncludeDev {
			continue
		}
		comp := &model.Component{
			Type: model.TypeLibrary, Ecosystem: "npm", Name: l.name, Version: l.version, PURL: purl(l.name, l.version),
			Locations: []string{f.Location}, FoundBy: Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: f.Name()},
		}
		switch {
		case l.dev:
			comp.Scope = model.ScopeExcluded
		case l.optional:
			comp.Scope = "optional"
		}
		if alg, sum, ok := integrity(l.integrity); ok {
			comp.Hashes = map[string]string{alg: sum}
		}
		// The same version is there more than once, for different peers: used wins over dev.
		if old := seen[comp.PURL]; old != nil {
			if old.Scope != comp.Scope && old.Scope != "" && comp.Scope != model.ScopeExcluded {
				old.Scope = comp.Scope
			}
			continue
		}
		seen[comp.PURL] = part.AddComponent(comp)
	}
	return part
}

// markDev marks what is not needed by the roots. If something is missing nothing is marked:
// a package that is used must not look like one of the development.
func markDev(all []*locked, roots []string) {
	by := map[string]*locked{}
	for _, l := range all {
		by[l.key] = l
	}
	used := map[*locked]bool{}
	for len(roots) > 0 {
		k := roots[len(roots)-1]
		roots = roots[:len(roots)-1]
		l := by[k]
		if l == nil {
			return
		}
		if !used[l] {
			used[l] = true
			roots = append(roots, l.needs...)
		}
	}
	for _, l := range all {
		l.dev = !used[l]
	}
}

type manifest struct {
	Dependencies map[string]string `json:"dependencies"`
	Optional     map[string]string `json:"optionalDependencies"`
	Workspaces   json.RawMessage   `json:"workspaces"`
}

func readManifest(tree fs.FS, dir string) (*manifest, error) {
	f, err := tree.Open(path.Join(dir, "package.json"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := &manifest{}
	return m, json.NewDecoder(io.LimitReader(f, maxSize)).Decode(m)
}

// splitName cuts "@scope/name@range" at the second @.
func splitName(s string) (name, rest string) {
	if i := strings.Index(s[min(1, len(s)):], "@"); i >= 0 {
		return s[:i+1], s[i+2:]
	}
	return s, ""
}

func (c *cataloger) catalogYarn(in plugin.Input, b []byte) (*model.Partial, error) {
	if bytes.Contains(b, []byte("\n__metadata:")) {
		return c.catalogBerry(in, b)
	}
	return c.catalogYarn1(in, b)
}

// catalogYarn1 reads the format of Yarn 1, which looks like YAML and is not.
func (c *cataloger) catalogYarn1(in plugin.Input, b []byte) (*model.Partial, error) {
	var all []*locked
	alias := map[string]string{} // every "name@range" to the key of its package
	var cur *locked
	deps := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \r")
		text := strings.TrimLeft(line, " ")
		switch indent := len(line) - len(text); {
		case text == "" || text[0] == '#':
		case indent == 0:
			specs := strings.Split(strings.TrimSuffix(text, ":"), ", ")
			for i := range specs {
				specs[i] = strings.Trim(specs[i], `"`)
			}
			cur, deps = &locked{key: specs[0]}, false
			var rng string
			cur.name, rng = splitName(specs[0])
			if real, ok := strings.CutPrefix(rng, "npm:"); ok { // "alias@npm:name@range"
				cur.name, _ = splitName(real)
			}
			for _, s := range specs {
				alias[s] = cur.key
			}
			all = append(all, cur)
		case cur == nil:
		case indent == 2:
			k, v, _ := strings.Cut(text, " ")
			v = strings.Trim(v, `"`)
			deps = k == "dependencies:" || k == "optionalDependencies:"
			switch k {
			case "version":
				cur.version = v
			case "integrity":
				cur.integrity = v
			}
		case indent == 4 && deps:
			k, v, _ := strings.Cut(text, " ")
			cur.needs = append(cur.needs, strings.Trim(k, `"`)+"@"+strings.Trim(v, `"`))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parsing yarn.lock: %w", err)
	}
	// The lock does not say what is for the development: package.json does.
	if m, err := readManifest(in.Tree(), path.Dir(in.File().Path)); err == nil && len(m.Workspaces) == 0 {
		var roots []string
		for _, d := range []map[string]string{m.Dependencies, m.Optional} {
			for n, r := range d {
				roots = append(roots, n+"@"+r)
			}
		}
		for _, l := range all {
			resolve(l.needs, alias)
		}
		resolve(roots, alias)
		markDev(all, roots)
	}
	return c.partial(in.File(), all), nil
}

func resolve(keys []string, alias map[string]string) {
	for i, k := range keys {
		if a, ok := alias[k]; ok {
			keys[i] = a
		}
	}
}

// catalogBerry reads the format of Yarn 2 and later.
func (c *cataloger) catalogBerry(in plugin.Input, b []byte) (*model.Partial, error) {
	var l map[string]struct {
		Version      string            `yaml:"version"`
		Resolution   string            `yaml:"resolution"`
		Dependencies map[string]string `yaml:"dependencies"`
	}
	if err := yaml.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing yarn.lock: %w", err)
	}
	var all []*locked
	alias := map[string]string{}
	var roots []string
	certain := true
	dir := path.Dir(in.File().Path)
	// "npm:" is implied in the old versions of the format.
	key := func(name, rng string) string {
		if !strings.Contains(rng, ":") {
			rng = "npm:" + rng
		}
		return name + "@" + rng
	}
	for _, k := range slices.Sorted(maps.Keys(l)) {
		if k == "__metadata" {
			continue
		}
		e := l[k]
		x := &locked{key: k, version: e.Version}
		var where string
		x.name, where = splitName(e.Resolution)
		for _, s := range strings.Split(k, ", ") {
			alias[s] = k
		}
		if w, ok := strings.CutPrefix(where, "workspace:"); ok {
			x.local = true
			if m, err := readManifest(in.Tree(), path.Join(dir, w)); err == nil {
				for _, d := range []map[string]string{m.Dependencies, m.Optional} {
					for n, r := range d {
						roots = append(roots, key(n, r))
					}
				}
			} else {
				certain = false
			}
		} else {
			for n, r := range e.Dependencies {
				x.needs = append(x.needs, key(n, r))
			}
		}
		all = append(all, x)
	}
	if certain && len(roots) > 0 {
		for _, x := range all {
			resolve(x.needs, alias)
		}
		resolve(roots, alias)
		markDev(all, roots)
	}
	return c.partial(in.File(), all), nil
}
