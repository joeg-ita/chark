// Package npm catalogs JavaScript packages from package-lock.json (lockfile versions 1, 2
// and 3), npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock and deno.lock; without them,
// from the packages in node_modules or from what package.json asks for.
package npm

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "npm"

const maxSize = 64 << 20

// Config of the plugin.
type Config struct {
	// IncludeDev lists also the devDependencies, with scope "excluded".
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
	switch f.Name() {
	case "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "deno.lock":
		return !strings.Contains(f.Path, "node_modules/")
	case "package.json":
		return isInstalled(f.Path) || locks.Ours(f.Path)
	}
	return false
}

type lockPackage struct {
	Name      string          `json:"name"`
	Version   string          `json:"version"`
	License   json.RawMessage `json:"license"`
	Dev       bool            `json:"dev"`
	Optional  bool            `json:"optional"`
	Link      bool            `json:"link"`
	Integrity string          `json:"integrity"`
}

// lockPackageV1 has its dependencies inside. In the later versions the same key has only their
// constraints, which are not read.
type lockPackageV1 struct {
	lockPackage
	Dependencies map[string]*lockPackageV1 `json:"dependencies"`
}

type lockFile struct {
	Name         string                    `json:"name"`
	Version      string                    `json:"version"`
	Packages     map[string]*lockPackage   `json:"packages"`
	Dependencies map[string]*lockPackageV1 `json:"dependencies"`
}

func (c *cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	switch in.File().Name() {
	case "yarn.lock":
		return c.catalogYarn(in, b)
	case "pnpm-lock.yaml":
		return c.catalogPnpm(in, b)
	case "bun.lock":
		return c.catalogBun(in, b)
	case "deno.lock":
		return c.catalogDeno(in, b)
	case "package.json":
		if isInstalled(in.File().Path) {
			return c.catalogInstalled(in, b)
		}
		return c.catalogManifest(in, b)
	}
	var l lockFile
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", in.File().Name(), err)
	}
	f := in.File()
	part := &model.Partial{}
	project := &model.Component{
		Type:       model.TypeApplication,
		Ecosystem:  "npm",
		Name:       l.Name,
		Version:    l.Version,
		PURL:       purl(l.Name, l.Version),
		Locations:  []string{f.Location},
		FoundBy:    Name,
		Identified: model.Identification{Method: model.IDManifest, Confidence: 0.8, Evidence: f.Name()},
	}
	if project.Name == "" {
		project.Name = "(unnamed)"
		project.PURL = ""
	}
	part.AddComponent(project)

	add := func(key, name string, p *lockPackage) {
		if p.Link || p.Version == "" || (p.Dev && !c.cfg.IncludeDev) {
			return
		}
		comp := &model.Component{
			Type:       model.TypeLibrary,
			Ecosystem:  "npm",
			Name:       name,
			Version:    p.Version,
			PURL:       purl(name, p.Version),
			Licenses:   licenses(p.License),
			Locations:  []string{f.Location},
			FoundBy:    Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: f.Name()},
			Properties: map[string]string{"npm:path": key},
		}
		switch {
		case p.Dev:
			comp.Scope = "excluded"
		case p.Optional:
			comp.Scope = "optional"
		}
		if alg, sum, ok := integrity(p.Integrity); ok {
			comp.Hashes = map[string]string{alg: sum}
		}
		part.AddComponent(comp)
		part.Relate(project.ID, comp.ID, model.RelDependsOn)
	}

	if len(l.Packages) > 0 { // lockfile v2 and v3
		keys := make([]string, 0, len(l.Packages))
		for k := range l.Packages {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if k == "" || !strings.Contains(k, "node_modules/") {
				continue // the root project and workspace sources
			}
			p := l.Packages[k]
			name := p.Name
			if name == "" {
				name = k[strings.LastIndex(k, "node_modules/")+len("node_modules/"):]
			}
			add(k, name, p)
		}
		return part, nil
	}
	var walk func(prefix string, deps map[string]*lockPackageV1)
	walk = func(prefix string, deps map[string]*lockPackageV1) { // lockfile v1
		names := make([]string, 0, len(deps))
		for n := range deps {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			key := prefix + "node_modules/" + n
			add(key, n, &deps[n].lockPackage)
			walk(key+"/", deps[n].Dependencies)
		}
	}
	walk("", l.Dependencies)
	return part, nil
}

func purl(name, version string) string {
	if name == "" {
		return ""
	}
	ns := ""
	if strings.HasPrefix(name, "@") {
		if i := strings.Index(name, "/"); i > 0 {
			ns, name = name[:i], name[i+1:]
		}
	}
	return packageurl.NewPackageURL(packageurl.TypeNPM, ns, name, version, nil, "").ToString()
}

// licenses accepts "MIT", {"type": "MIT"} and [{"type": "MIT"}].
func licenses(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil && s != "" {
		return []string{s}
	}
	var o struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &o) == nil && o.Type != "" {
		return []string{o.Type}
	}
	var arr []struct {
		Type string `json:"type"`
	}
	var out []string
	if json.Unmarshal(raw, &arr) == nil {
		for _, a := range arr {
			if a.Type != "" {
				out = append(out, a.Type)
			}
		}
	}
	return out
}

// integrity converts an SRI hash ("sha512-<base64>") into a CycloneDX algorithm and hex.
func integrity(sri string) (string, string, bool) {
	sri, _, _ = strings.Cut(sri, " ") // several hashes: the first one
	alg, b64, ok := strings.Cut(sri, "-")
	if !ok {
		return "", "", false
	}
	names := map[string]string{"sha1": "SHA-1", "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}
	name, ok := names[alg]
	if !ok {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", "", false
	}
	return name, hex.EncodeToString(raw), true
}
