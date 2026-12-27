package npm

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

type pnpmPackage struct {
	Name       string `yaml:"name"`
	Version    string `yaml:"version"` // only if it is not in the key
	Dev        bool   `yaml:"dev"`     // until version 6 of the format
	Optional   bool   `yaml:"optional"`
	Resolution struct {
		Integrity string `yaml:"integrity"`
	} `yaml:"resolution"`
	Dependencies map[string]string `yaml:"dependencies"`
	Optionals    map[string]string `yaml:"optionalDependencies"`
}

type pnpmLock struct {
	Packages  map[string]pnpmPackage `yaml:"packages"`
	Snapshots map[string]pnpmPackage `yaml:"snapshots"` // from version 9: the packages with their peers
	Importers map[string]struct {
		Dependencies map[string]pnpmImport `yaml:"dependencies"`
		Optionals    map[string]pnpmImport `yaml:"optionalDependencies"`
	} `yaml:"importers"`
}

type pnpmImport struct {
	Version string `yaml:"version"`
}

// UnmarshalYAML accepts also the short form of the old versions.
func (i *pnpmImport) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		i.Version = n.Value
		return nil
	}
	type plain pnpmImport
	return n.Decode((*plain)(i))
}

// catalogPnpm reads pnpm-lock.yaml. Newer versions write two documents: the first is for pnpm
// itself, and is read too.
func (c *cataloger) catalogPnpm(in plugin.Input, b []byte) (*model.Partial, error) {
	d := yaml.NewDecoder(bytes.NewReader(b))
	var all []*locked
	for i := 0; ; i++ {
		var l pnpmLock
		if err := d.Decode(&l); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("parsing pnpm-lock.yaml: %w", err)
		}
		all = append(all, l.list()...)
	}
	return c.partial(in.File(), all), nil
}

func (l *pnpmLock) list() []*locked {
	var all []*locked
	if len(l.Snapshots) == 0 {
		for _, k := range slices.Sorted(maps.Keys(l.Packages)) {
			p := l.Packages[k]
			x := &locked{key: k, dev: p.Dev, optional: p.Optional, integrity: p.Resolution.Integrity}
			x.name, x.version = pnpmKey(k)
			if p.Name != "" {
				x.name = p.Name
			}
			if p.Version != "" {
				x.version = p.Version
			}
			all = append(all, x)
		}
		return all
	}
	for _, k := range slices.Sorted(maps.Keys(l.Snapshots)) {
		s := l.Snapshots[k]
		base, _, _ := strings.Cut(k, "(")
		p := l.Packages[base]
		x := &locked{key: k, optional: s.Optional, integrity: p.Resolution.Integrity}
		x.name, x.version = pnpmKey(k)
		if p.Version != "" {
			x.version = p.Version
		}
		for _, deps := range []map[string]string{s.Dependencies, s.Optionals} {
			for n, v := range deps {
				if k := l.key(n, v); k != "" {
					x.needs = append(x.needs, k)
				}
			}
		}
		all = append(all, x)
	}
	var roots []string
	for _, i := range l.Importers {
		for _, deps := range []map[string]pnpmImport{i.Dependencies, i.Optionals} {
			for n, v := range deps {
				if k := l.key(n, v.Version); k != "" {
					roots = append(roots, k)
				}
			}
		}
	}
	markDev(all, roots)
	return all
}

// key of the snapshot of a dependency: its version, or the whole key if it has another name.
// It is empty for a directory of the project.
func (l *pnpmLock) key(name, version string) string {
	if strings.HasPrefix(version, "link:") {
		return ""
	}
	if _, ok := l.Snapshots[version]; ok {
		return version
	}
	return name + "@" + version
}

// pnpmKey reads "name@1.2.3(peer@1.0.0)", with a slash before it in version 6, and
// "/name/1.2.3_peer@1.0.0" of version 5. A name can contain "_".
func pnpmKey(k string) (name, version string) {
	k, _, _ = strings.Cut(k, "(")
	bare, old := strings.CutPrefix(k, "/")
	slashes := strings.Count(bare[:min(1, len(bare))], "@") // one in the name if it has a scope
	if name, version = splitName(bare); version != "" && (!old || strings.Count(name, "/") == slashes) {
		return name, version
	}
	if !old { // a directory or a repository: host/owner/name/commit
		i := strings.LastIndex(bare, "/")
		if i < 0 {
			return "", ""
		}
		return bare[:i], bare[i+1:]
	}
	parts := strings.SplitN(bare, "/", slashes+2)
	if len(parts) < slashes+2 {
		return "", ""
	}
	version, _, _ = strings.Cut(parts[slashes+1], "_")
	return strings.Join(parts[:slashes+1], "/"), version
}
