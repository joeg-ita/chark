// Package cpp catalogs the C and C++ libraries of the package managers Conan (conan.lock,
// conanfile.txt) and vcpkg (vcpkg.json and the list of the installed ones).
package cpp

import (
	"bufio"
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
const Name = "cpp"

const maxSize = 64 << 20

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string  { return Name }
func (cataloger) Offline() bool { return true }

func (cataloger) Match(f plugin.FileInfo) bool {
	switch f.Name() {
	case "conan.lock", "conanfile.txt", "vcpkg.json":
		return true
	case "status":
		return path.Base(path.Dir(f.Path)) == "vcpkg"
	}
	return false
}

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	f := in.File()
	switch f.Name() {
	case "conan.lock":
		return catalogConanLock(f, b)
	case "conanfile.txt":
		return catalogConanfile(f, b), nil
	case "vcpkg.json":
		return catalogVcpkg(in, b)
	}
	return catalogInstalled(f, b), nil
}

func component(f plugin.FileInfo, ecosystem, name, version, method string, confidence float64) *model.Component {
	return &model.Component{
		Type: model.TypeLibrary, Ecosystem: ecosystem, Name: name, Version: version,
		PURL:      packageurl.NewPackageURL(ecosystem, "", name, version, nil, "").ToString(),
		Locations: []string{f.Location}, FoundBy: Name,
		Identified: model.Identification{Method: method, Confidence: confidence, Evidence: f.Name()},
	}
}

// refRe is a reference of Conan: name/version@user/channel#revision%time.
var refRe = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_.+-]*)/([^@#%:\s]+)(?:@([^/#%\s]*)/?([^#%:\s]*))?`)

// conan adds the package of a reference; an interval of versions is only a constraint.
func conan(part *model.Partial, f plugin.FileInfo, ref, method string, confidence float64, tool bool) {
	name, constraint, isRange := strings.Cut(ref, "/[")
	c := &model.Component{}
	if isRange {
		c = component(f, packageurl.TypeConan, name, "", method, 0.4)
		constraint, _, _ = strings.Cut(constraint, "]")
		c.Properties = map[string]string{"conan:constraint": constraint}
	} else {
		m := refRe.FindStringSubmatch(ref)
		if m == nil {
			return
		}
		c = component(f, packageurl.TypeConan, m[1], m[2], method, confidence)
		if m[3] != "" && m[3] != "_" { // not of the public repository
			c.PURL = packageurl.NewPackageURL(packageurl.TypeConan, m[3], m[1], m[2], packageurl.Qualifiers{{Key: "channel", Value: m[4]}}, "").ToString()
		}
	}
	if tool {
		c.Scope = model.ScopeExcluded
	}
	part.AddComponent(c)
}

func catalogConanLock(f plugin.FileInfo, b []byte) (*model.Partial, error) {
	var l struct {
		Requires []string `json:"requires"` // Conan 2
		Build    []string `json:"build_requires"`
		Python   []string `json:"python_requires"`
		Graph    struct { // Conan 1
			Nodes map[string]struct {
				Ref     string `json:"ref"`
				Path    string `json:"path"`
				Context string `json:"context"`
			} `json:"nodes"`
		} `json:"graph_lock"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing conan.lock: %w", err)
	}
	part := &model.Partial{}
	for _, r := range l.Requires {
		conan(part, f, r, model.IDMetadata, 0.9, false)
	}
	for _, r := range append(l.Build, l.Python...) {
		conan(part, f, r, model.IDMetadata, 0.9, true)
	}
	for _, k := range slices.Sorted(maps.Keys(l.Graph.Nodes)) {
		if n := l.Graph.Nodes[k]; n.Path == "" { // with a path it is the project
			conan(part, f, n.Ref, model.IDMetadata, 0.9, n.Context == "build")
		}
	}
	return part, nil
}

func catalogConanfile(f plugin.FileInfo, b []byte) *model.Partial {
	part := &model.Partial{}
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), " #")
		line = strings.TrimSpace(line)
		switch {
		case line == "" || line[0] == '#':
		case line[0] == '[':
			section = strings.Trim(line, "[]")
		case section == "requires":
			conan(part, f, line, model.IDManifest, 0.8, false)
		case section == "tool_requires", section == "build_requires", section == "test_requires":
			conan(part, f, line, model.IDManifest, 0.8, true)
		}
	}
	return part
}

// dependency of vcpkg.json: a name, or an object.
type dependency struct {
	Name    string `json:"name"`
	Minimum string `json:"version>="`
	Host    bool   `json:"host"` // a tool of the build
}

func (d *dependency) UnmarshalJSON(b []byte) error {
	if json.Unmarshal(b, &d.Name) == nil {
		return nil
	}
	type plain dependency
	return json.Unmarshal(b, (*plain)(d))
}

// catalogVcpkg reads a manifest. Its versions come from a baseline that is not in the file:
// only those of the overrides are certain.
func catalogVcpkg(in plugin.Input, b []byte) (*model.Partial, error) {
	f := in.File()
	var m struct {
		Name         string                       `json:"name"`
		Dependencies []dependency                 `json:"dependencies"`
		Overrides    []map[string]json.RawMessage `json:"overrides"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parsing vcpkg.json: %w", err)
	}
	versionOf := func(o map[string]json.RawMessage) string {
		for _, k := range []string{"version", "version-semver", "version-date", "version-string"} {
			var version string
			if json.Unmarshal(o[k], &version) == nil && version != "" {
				return port(version)
			}
		}
		return ""
	}
	exact := map[string]string{}
	for _, o := range m.Overrides {
		var name string
		_ = json.Unmarshal(o["name"], &name)
		if v := versionOf(o); v != "" {
			exact[name] = v
		}
	}
	part := &model.Partial{}
	// The recipe of a port, in a registry or in an overlay: it says what is built.
	if m.Name != "" && locks.Here(in.Tree(), path.Dir(f.Path), "portfile.cmake") {
		var own map[string]json.RawMessage
		if err := json.Unmarshal(b, &own); err != nil {
			return nil, fmt.Errorf("parsing vcpkg.json: %w", err)
		}
		c := component(f, packageurl.TypeVcpkg, m.Name, versionOf(own), model.IDManifest, 0.8)
		part.AddComponent(c)
	}
	normal := map[string]bool{}
	for _, d := range m.Dependencies {
		normal[d.Name] = normal[d.Name] || !d.Host
	}
	seen := map[string]bool{}
	for _, d := range m.Dependencies {
		if d.Name == "" || d.Host && normal[d.Name] || seen[d.Name] {
			continue // what the build uses and the program too is of the program
		}
		seen[d.Name] = true
		c := component(f, packageurl.TypeVcpkg, d.Name, "", model.IDManifest, 0.4)
		if v := exact[d.Name]; v != "" {
			c = component(f, packageurl.TypeVcpkg, d.Name, v, model.IDManifest, 0.8)
		} else if d.Minimum != "" {
			c.Properties = map[string]string{"vcpkg:constraint": ">=" + d.Minimum}
		}
		if d.Host {
			c.Scope = model.ScopeExcluded
		}
		part.AddComponent(c)
	}
	return part, nil
}

// port removes the revision of the recipe: 1.3.1#2 is 1.3.1.
func port(version string) string { v, _, _ := strings.Cut(version, "#"); return v }

// catalogInstalled reads installed/vcpkg/status, in the format of dpkg.
func catalogInstalled(f plugin.FileInfo, b []byte) *model.Partial {
	part := &model.Partial{}
	last := map[string]map[string]string{} // the file is a journal: the last word on a package counts
	var order []string
	for _, p := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n\n") {
		fields := map[string]string{}
		for _, line := range strings.Split(p, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok && line[0] != ' ' {
				fields[k] = strings.TrimSpace(v)
			}
		}
		if fields["Package"] == "" || fields["Feature"] != "" {
			continue
		}
		key := fields["Package"] + ":" + fields["Architecture"]
		if last[key] == nil {
			order = append(order, key)
		}
		last[key] = fields
	}
	for _, k := range order {
		if p := last[k]; p["Status"] == "install ok installed" {
			c := component(f, packageurl.TypeVcpkg, p["Package"], port(p["Version"]), model.IDMetadata, 0.95)
			c.PURL = packageurl.NewPackageURL(packageurl.TypeVcpkg, "", p["Package"], c.Version, packageurl.Qualifiers{{Key: "triplet", Value: p["Architecture"]}}, "").ToString()
			part.AddComponent(c)
		}
	}
	return part
}
