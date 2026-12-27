// Package golang catalogs Go modules: go.mod files and the build information embedded in
// Go binaries (ELF, PE, Mach-O), which lists the exact module versions compiled in.
package golang

import (
	"context"
	"debug/buildinfo"
	"fmt"
	"log/slog"
	"runtime/debug"
	"strings"

	"github.com/package-url/packageurl-go"
	"golang.org/x/mod/modfile"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "go"

const maxModSize = 16 << 20

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return cataloger{}, nil
}

type cataloger struct{}

func (cataloger) Name() string  { return Name }
func (cataloger) Offline() bool { return true }

var binaryMagic = [][]byte{
	[]byte("\x7fELF"),
	[]byte("MZ"),
	{0xfe, 0xed, 0xfa, 0xce}, {0xce, 0xfa, 0xed, 0xfe}, // Mach-O 32
	{0xfe, 0xed, 0xfa, 0xcf}, {0xcf, 0xfa, 0xed, 0xfe}, // Mach-O 64
}

func (cataloger) Match(f plugin.FileInfo) bool {
	if f.Name() == "go.mod" {
		return true
	}
	switch f.Ext() {
	case ".class", ".jar", ".o", ".a":
		return false
	}
	return f.Size > 0 && f.HasMagic(binaryMagic...)
}

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	if in.File().Name() == "go.mod" {
		return catalogMod(in)
	}
	return catalogBinary(in)
}

func catalogBinary(in plugin.Input) (*model.Partial, error) {
	ra, _, err := in.ReaderAt()
	if err != nil {
		return nil, err
	}
	bi, err := buildinfo.Read(ra)
	if err != nil {
		return nil, nil // not a Go binary, or stripped of build information: nothing to say
	}
	f := in.File()
	part := &model.Partial{}
	mainPath := bi.Main.Path
	if mainPath == "" {
		mainPath = bi.Path
	}
	name := mainPath
	if name == "" || name == "command-line-arguments" {
		name = f.Name()
	}
	main := &model.Component{
		Type:       model.TypeApplication,
		Ecosystem:  "golang",
		Name:       name,
		Version:    moduleVersion(bi.Main.Version),
		Locations:  []string{f.Location},
		FoundBy:    Name,
		Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.95, Evidence: "go buildinfo"},
		Properties: binaryProperties(bi),
	}
	if mainPath != "" && mainPath != "command-line-arguments" {
		main.PURL = purl(mainPath, main.Version)
	}
	part.AddComponent(main)

	if gv := stdlibVersion(bi.GoVersion); gv != "" {
		std := &model.Component{
			Type:       model.TypeLibrary,
			Ecosystem:  "golang",
			Name:       "stdlib",
			Version:    gv,
			PURL:       purl("stdlib", gv),
			Locations:  []string{f.Location},
			FoundBy:    Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.95, Evidence: "go buildinfo"},
			Properties: map[string]string{"go:toolchain": bi.GoVersion},
		}
		part.AddComponent(std)
		part.Relate(main.ID, std.ID, model.RelDependsOn)
	}
	for _, d := range bi.Deps {
		dep := moduleComponent(d, f.Location)
		part.AddComponent(dep)
		part.Relate(main.ID, dep.ID, model.RelDependsOn)
	}
	return part, nil
}

func moduleComponent(d *debug.Module, loc string) *model.Component {
	c := &model.Component{
		Type:       model.TypeLibrary,
		Ecosystem:  "golang",
		Name:       d.Path,
		Version:    moduleVersion(d.Version),
		Locations:  []string{loc},
		FoundBy:    Name,
		Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.95, Evidence: "go buildinfo"},
	}
	props := map[string]string{}
	if d.Sum != "" {
		props["go:sum"] = d.Sum
	}
	if r := d.Replace; r != nil {
		// The code compiled in is the replacement's.
		props["go:replaced"] = d.Path + "@" + d.Version
		c.Name, c.Version = r.Path, moduleVersion(r.Version)
		if r.Sum != "" {
			props["go:sum"] = r.Sum
		}
		if r.Version == "" {
			props["go:replace-local"] = r.Path
		}
	}
	if len(props) > 0 {
		c.Properties = props
	}
	if c.Version != "" {
		c.PURL = purl(c.Name, c.Version)
	}
	return c
}

func binaryProperties(bi *buildinfo.BuildInfo) map[string]string {
	props := map[string]string{"go:toolchain": bi.GoVersion}
	for _, s := range bi.Settings {
		switch s.Key {
		case "GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT", "GOFIPS140", "-trimpath", "-buildmode",
			"vcs", "vcs.revision", "vcs.time", "vcs.modified":
			props["go:"+s.Key] = s.Value
		}
	}
	return props
}

// moduleVersion drops the placeholders Go uses for unversioned builds.
func moduleVersion(v string) string {
	if v == "(devel)" {
		return ""
	}
	return v
}

// stdlibVersion converts "go1.22.3 X:boringcrypto" into "1.22.3" (the form OSV uses for the
// Go standard library).
func stdlibVersion(gv string) string {
	gv, _, _ = strings.Cut(gv, " ")
	gv = strings.TrimPrefix(gv, "go")
	if gv == "" || strings.HasPrefix(gv, "devel") {
		return ""
	}
	return gv
}

func purl(path, version string) string {
	ns, name := "", path
	if i := strings.LastIndex(path, "/"); i >= 0 {
		ns, name = path[:i], path[i+1:]
	}
	return packageurl.NewPackageURL(packageurl.TypeGolang, ns, name, version, nil, "").ToString()
}

func catalogMod(in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxModSize)
	if err != nil {
		return nil, err
	}
	f := in.File()
	mf, err := modfile.Parse(f.Path, b, nil)
	if err != nil {
		return nil, fmt.Errorf("parsing go.mod: %w", err)
	}
	part := &model.Partial{}
	if mf.Module == nil {
		return part, nil
	}
	main := &model.Component{
		Type:       model.TypeApplication,
		Ecosystem:  "golang",
		Name:       mf.Module.Mod.Path,
		PURL:       purl(mf.Module.Mod.Path, ""),
		Locations:  []string{f.Location},
		FoundBy:    Name,
		Identified: model.Identification{Method: model.IDManifest, Confidence: 0.8, Evidence: "go.mod"},
	}
	if mf.Go != nil {
		main.Properties = map[string]string{"go:go": mf.Go.Version}
	}
	if mf.Toolchain != nil {
		if main.Properties == nil {
			main.Properties = map[string]string{}
		}
		main.Properties["go:toolchain"] = mf.Toolchain.Name
	}
	part.AddComponent(main)

	replaces := map[string]*modfile.Replace{}
	for _, r := range mf.Replace {
		replaces[r.Old.Path+"@"+r.Old.Version] = r
		if r.Old.Version == "" {
			replaces[r.Old.Path+"@"] = r
		}
	}
	for _, r := range mf.Require {
		d := &debug.Module{Path: r.Mod.Path, Version: r.Mod.Version}
		rep := replaces[r.Mod.Path+"@"+r.Mod.Version]
		if rep == nil {
			rep = replaces[r.Mod.Path+"@"]
		}
		if rep != nil {
			d.Replace = &debug.Module{Path: rep.New.Path, Version: rep.New.Version}
		}
		dep := moduleComponent(d, f.Location)
		// go.mod lists the minimum versions of the module graph, which with MVS are the
		// selected ones for the direct requirements of a tidy module.
		dep.Identified = model.Identification{Method: model.IDManifest, Confidence: 0.8, Evidence: "go.mod"}
		if r.Indirect {
			if dep.Properties == nil {
				dep.Properties = map[string]string{}
			}
			dep.Properties["go:indirect"] = "true"
		}
		part.AddComponent(dep)
		part.Relate(main.ID, dep.ID, model.RelDependsOn)
	}
	return part, nil
}
