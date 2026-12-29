package npm

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// plainJSON removes what JSON with comments has more than JSON: the comments, and the commas
// before a closing bracket.
func plainJSON(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			start := i
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			out = append(out, b[start:min(i+1, len(b))]...)
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for i < len(b) && b[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			for i += 2; i+1 < len(b) && (b[i] != '*' || b[i+1] != '/'); i++ {
			}
			i++
		case c == ']' || c == '}':
			end := len(out)
			for end > 0 && strings.IndexByte(" \t\r\n", out[end-1]) >= 0 {
				end--
			}
			if end > 0 && out[end-1] == ',' {
				out = out[:end-1]
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// bunNeeds is what a package or a workspace of bun.lock depends on.
type bunNeeds struct {
	Dependencies map[string]string `json:"dependencies"`
	Optional     map[string]string `json:"optionalDependencies"`
	Peers        map[string]string `json:"peerDependencies"`
}

// catalogBun reads bun.lock. The key of a package is where it would be in node_modules:
// "a/b" is the b that only a uses.
func (c *cataloger) catalogBun(in plugin.Input, b []byte) (*model.Partial, error) {
	var l struct {
		Workspaces map[string]bunNeeds          `json:"workspaces"`
		Packages   map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(plainJSON(b), &l); err != nil {
		return nil, fmt.Errorf("parsing bun.lock: %w", err)
	}
	// find returns the key of the package that a name means for another.
	find := func(from, name string) string {
		for from != "" {
			if _, ok := l.Packages[from+"/"+name]; ok {
				return from + "/" + name
			}
			i := strings.LastIndexByte(from, '/')
			if i > 0 && strings.HasPrefix(from[strings.LastIndexByte(from[:i], '/')+1:], "@") {
				i = strings.LastIndexByte(from[:i], '/') // a scope is a part of the name
			}
			from = from[:max(i, 0)]
		}
		return name
	}
	var all []*locked
	for _, k := range slices.Sorted(maps.Keys(l.Packages)) {
		p := l.Packages[k]
		var id string
		if len(p) == 0 || json.Unmarshal(p[0], &id) != nil {
			continue
		}
		x := &locked{key: k}
		x.name, x.version = splitName(id)
		x.local = strings.HasPrefix(x.version, "workspace:") || strings.HasPrefix(x.version, "file:") || strings.HasPrefix(x.version, "link:")
		var last string
		if json.Unmarshal(p[len(p)-1], &last) == nil && strings.HasPrefix(last, "sha") {
			x.integrity = last
		}
		for _, raw := range p[1:] {
			var n bunNeeds
			if json.Unmarshal(raw, &n) != nil {
				continue
			}
			for _, d := range []map[string]string{n.Dependencies, n.Optional} {
				for name := range d {
					x.needs = append(x.needs, find(k, name))
				}
			}
			for name := range n.Peers { // they can be missing
				if to := find(k, name); l.Packages[to] != nil {
					x.needs = append(x.needs, to)
				}
			}
		}
		all = append(all, x)
	}
	// Those that do not run on this system are not in the lock.
	for _, x := range all {
		x.needs = slices.DeleteFunc(x.needs, func(k string) bool { return l.Packages[k] == nil })
	}
	var roots []string
	for _, w := range l.Workspaces {
		for _, d := range []map[string]string{w.Dependencies, w.Optional} {
			for name := range d {
				roots = append(roots, name)
			}
		}
	}
	if len(l.Workspaces) > 0 {
		markDev(all, roots)
	}
	return c.partial(in.File(), all), nil
}

// catalogDeno reads deno.lock: the packages of npm and of JSR. The modules imported by URL have
// no version of their own.
func (c *cataloger) catalogDeno(in plugin.Input, b []byte) (*model.Partial, error) {
	type packages struct {
		NPM map[string]struct {
			Integrity string `json:"integrity"`
		} `json:"npm"`
		JSR map[string]json.RawMessage `json:"jsr"`
	}
	var l struct {
		packages
		Packages packages `json:"packages"` // until version 3
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing deno.lock: %w", err)
	}
	f := in.File()
	var all []*locked
	var jsr []string
	for _, p := range []packages{l.packages, l.Packages} {
		for _, k := range slices.Sorted(maps.Keys(p.NPM)) {
			x := &locked{key: k, integrity: p.NPM[k].Integrity}
			x.name, x.version = splitName(k)
			x.version, _, _ = strings.Cut(x.version, "_") // the peers come after it
			all = append(all, x)
		}
		jsr = append(jsr, slices.Sorted(maps.Keys(p.JSR))...)
	}
	part := c.partial(f, all)
	for _, k := range jsr {
		name, version := splitName(k)
		scope, short, ok := strings.Cut(name, "/")
		if !ok || version == "" {
			continue
		}
		part.AddComponent(&model.Component{
			Type: model.TypeLibrary, Ecosystem: "jsr", Name: name, Version: version,
			PURL:      packageurl.NewPackageURL("jsr", scope, short, version, nil, "").ToString(),
			Locations: []string{f.Location}, FoundBy: Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: f.Name()},
		})
	}
	return part, nil
}
