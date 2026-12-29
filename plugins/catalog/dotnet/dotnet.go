// Package dotnet catalogs NuGet packages: what a published application says of itself
// (.deps.json), the lock files, packages.config, the projects, the .nuspec of a package and, for
// the libraries that none of them names, the assemblies.
package dotnet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "dotnet"

const maxSize = 64 << 20

// central is the file with the versions of all the projects below it.
const central = "Directory.Packages.props"

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string  { return Name }
func (cataloger) Offline() bool { return true }

func (cataloger) Match(f plugin.FileInfo) bool { return reader(f.Name()) != nil || isAssembly(f) }

// reader returns the function for a file, by its name.
func reader(name string) func(plugin.Input, []byte) (*model.Partial, error) {
	name = strings.ToLower(name)
	switch {
	case strings.HasSuffix(name, ".deps.json"), name == "project.assets.json":
		return catalogLibraries
	case name == "packages.lock.json":
		return catalogLock
	case name == "packages.config":
		return catalogConfig
	}
	switch path.Ext(name) {
	case ".csproj", ".fsproj", ".vbproj":
		return catalogProject
	case ".nuspec":
		return catalogSpec
	}
	return nil
}

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	if isAssembly(in.File()) {
		return catalogAssembly(in)
	}
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	part, err := reader(in.File().Name())(in, bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")))
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", in.File().Name(), err)
	}
	return part, nil
}

func component(f plugin.FileInfo, name, version, method string, confidence float64) *model.Component {
	return &model.Component{
		Type: model.TypeLibrary, Ecosystem: "nuget", Name: name, Version: version,
		PURL:      packageurl.NewPackageURL(packageurl.TypeNuget, "", name, version, nil, "").ToString(),
		Locations: []string{f.Location}, FoundBy: Name,
		Identified: model.Identification{Method: method, Confidence: confidence, Evidence: f.Name()},
	}
}

// hash of a package, as NuGet writes it.
func hash(b64 string) map[string]string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(b64, "sha512-"))
	if err != nil || len(b) != 64 {
		return nil
	}
	return map[string]string{"SHA-512": hex.EncodeToString(b)}
}

// catalogLibraries reads the list of a published application, or the one that a restore
// leaves in obj: both have "libraries": {"Name/1.2.3": …}.
func catalogLibraries(in plugin.Input, b []byte) (*model.Partial, error) {
	var l struct {
		Libraries map[string]struct {
			Type   string `json:"type"`
			SHA512 string `json:"sha512"`
		} `json:"libraries"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	part := &model.Partial{}
	for _, k := range slices.Sorted(maps.Keys(l.Libraries)) {
		name, version, ok := strings.Cut(k, "/")
		x := l.Libraries[k]
		switch strings.ToLower(x.Type) {
		case "package":
		case "runtimepack": // the runtime of a self-contained application
			name = strings.TrimPrefix(name, "runtimepack.")
		default:
			continue // the project itself, or an assembly without a package
		}
		if ok && name != "" {
			c := component(in.File(), name, version, model.IDMetadata, 0.95)
			c.Hashes = hash(x.SHA512)
			part.AddComponent(c)
		}
	}
	return part, nil
}

func catalogLock(in plugin.Input, b []byte) (*model.Partial, error) {
	var l struct {
		Dependencies map[string]map[string]struct { // by framework
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
			Hash     string `json:"contentHash"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	part := &model.Partial{}
	seen := map[string]bool{}
	for _, framework := range slices.Sorted(maps.Keys(l.Dependencies)) {
		for _, name := range slices.Sorted(maps.Keys(l.Dependencies[framework])) {
			d := l.Dependencies[framework][name]
			if strings.EqualFold(d.Type, "Project") || seen[name+"/"+d.Resolved] {
				continue
			}
			seen[name+"/"+d.Resolved] = true
			c := component(in.File(), name, d.Resolved, model.IDMetadata, 0.9)
			c.Hashes = hash(d.Hash)
			part.AddComponent(c)
		}
	}
	return part, nil
}

// decodeXML does not convert the encodings: the names and the versions are ASCII.
func decodeXML(b []byte, v any) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	return d.Decode(v)
}

func catalogConfig(in plugin.Input, b []byte) (*model.Partial, error) {
	var l struct {
		Packages []struct {
			ID      string `xml:"id,attr"`
			Version string `xml:"version,attr"`
			Dev     bool   `xml:"developmentDependency,attr"`
		} `xml:"package"`
	}
	if err := decodeXML(b, &l); err != nil {
		return nil, err
	}
	part := &model.Partial{}
	for _, p := range l.Packages {
		if p.ID == "" {
			continue
		}
		c := component(in.File(), p.ID, p.Version, model.IDMetadata, 0.9)
		if p.Dev {
			c.Scope = model.ScopeExcluded
		}
		part.AddComponent(c)
	}
	return part, nil
}

func catalogSpec(in plugin.Input, b []byte) (*model.Partial, error) {
	var s struct {
		Metadata struct {
			ID      string `xml:"id"`
			Version string `xml:"version"`
			License struct {
				Type  string `xml:"type,attr"`
				Value string `xml:",chardata"`
			} `xml:"license"`
		} `xml:"metadata"`
	}
	if err := decodeXML(b, &s); err != nil {
		return nil, err
	}
	part := &model.Partial{}
	m := s.Metadata
	if m.ID == "" || strings.Contains(m.ID+m.Version, "$") {
		return part, nil // a template that the build completes
	}
	if strings.Trim(m.Version, "0.") == "" {
		m.Version = "" // the build writes the real one
	}
	c := component(in.File(), m.ID, m.Version, model.IDMetadata, 0.95)
	if m.License.Type == "expression" {
		c.Licenses = []string{strings.TrimSpace(m.License.Value)}
	}
	part.AddComponent(c)
	return part, nil
}

// reference is a package of a project, or its version for all of them.
type reference struct {
	Include  string `xml:"Include,attr"`
	Version  string `xml:"Version,attr"`
	Element  string `xml:"Version"`
	Override string `xml:"VersionOverride,attr"`
	Private  string `xml:"PrivateAssets,attr"`
	Private2 string `xml:"PrivateAssets"`
}

func (r reference) version() string {
	for _, v := range []string{r.Override, r.Version, r.Element} {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return ""
}

type project struct {
	Properties []struct {
		Values []struct {
			XMLName xml.Name
			Value   string `xml:",chardata"`
		} `xml:",any"`
	} `xml:"PropertyGroup"`
	Items []struct {
		References []reference `xml:"PackageReference"`
		Versions   []reference `xml:"PackageVersion"`
		Global     []reference `xml:"GlobalPackageReference"`
	} `xml:"ItemGroup"`
}

func (p *project) properties(into map[string]string) {
	for _, g := range p.Properties {
		for _, v := range g.Values {
			into[strings.ToLower(v.XMLName.Local)] = strings.TrimSpace(v.Value)
		}
	}
}

var (
	propertyRe = regexp.MustCompile(`\$\(([A-Za-z0-9_.-]+)\)`)
	// "1.2.3" is the lowest accepted, and the one that NuGet takes; "[1.2.3]" the only one.
	exactRe = regexp.MustCompile(`^(?:\[\s*)?(\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?)(?:\s*\])?$`)
)

// catalogProject lists what a project asks for. The packages that these need are not there:
// a lock file, or the published application, says them.
func catalogProject(in plugin.Input, b []byte) (*model.Partial, error) {
	part := &model.Partial{}
	dir := path.Dir(in.File().Path)
	for _, better := range []string{"packages.lock.json", "obj/project.assets.json"} {
		if _, err := fs.Stat(in.Tree(), path.Join(dir, better)); err == nil {
			return part, nil
		}
	}
	var p project
	if err := decodeXML(b, &p); err != nil {
		return nil, err
	}
	props, versions := map[string]string{}, map[string]string{}
	var global []reference
	if c, err := centralVersions(in.Tree(), dir); err != nil {
		return nil, err
	} else if c != nil {
		c.properties(props)
		for _, g := range c.Items {
			global = append(global, g.Global...)
			for _, v := range g.Versions {
				versions[strings.ToLower(v.Include)] = v.version()
			}
		}
	}
	p.properties(props)
	add := func(r reference, dev bool) {
		if r.Include == "" || strings.Contains(r.Include, "$(") {
			return // Update and Remove change the ones of other files
		}
		asked := r.version()
		if asked == "" {
			asked = versions[strings.ToLower(r.Include)]
		}
		asked = propertyRe.ReplaceAllStringFunc(asked, func(m string) string {
			if v := props[strings.ToLower(m[2:len(m)-1])]; v != "" {
				return v
			}
			return m
		})
		version, confidence := "", 0.4
		if m := exactRe.FindStringSubmatch(asked); m != nil && strings.HasPrefix(asked, "[") == strings.HasSuffix(asked, "]") {
			version, confidence = m[1], 0.8
		}
		c := component(in.File(), r.Include, version, model.IDManifest, confidence)
		if version == "" && asked != "" {
			c.Properties = map[string]string{"dotnet:constraint": asked}
		}
		if dev || strings.EqualFold(r.Private, "all") || strings.EqualFold(strings.TrimSpace(r.Private2), "all") {
			c.Scope = model.ScopeExcluded // analyzers and tools of the build
		}
		part.AddComponent(c)
	}
	for _, g := range p.Items {
		for _, r := range g.References {
			add(r, false)
		}
	}
	for _, r := range global {
		add(r, true)
	}
	return part, nil
}

// centralVersions reads the nearest Directory.Packages.props, as NuGet does.
func centralVersions(tree fs.FS, dir string) (*project, error) {
	for {
		f, err := tree.Open(path.Join(dir, central))
		if err == nil {
			defer f.Close()
			b, err := io.ReadAll(io.LimitReader(f, maxSize))
			if err != nil {
				return nil, err
			}
			p := &project{}
			if err := decodeXML(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), p); err != nil {
				return nil, fmt.Errorf("%s: %w", central, err)
			}
			return p, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if dir == "." || dir == "/" {
			return nil, nil
		}
		dir = path.Dir(dir)
	}
}
