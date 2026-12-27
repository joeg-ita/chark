package dotnet

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func run(t *testing.T, name, data string, siblings map[string]string) (*model.Partial, []string, error) {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil || p.Name() != Name || !plugin.IsOffline(p) {
		t.Fatalf("%v, %v", p, err)
	}
	s := map[string][]byte{}
	for k, v := range siblings {
		s[k] = []byte(v)
	}
	in := plugintest.NewInput(name, []byte(data), s)
	if !p.(plugin.Cataloger).Match(in.File()) {
		t.Fatalf("%s does not match", name)
	}
	part, err := p.(plugin.Cataloger).Catalog(context.Background(), in)
	var got []string
	if err == nil {
		for _, c := range part.Components {
			x := strings.TrimSpace(strings.TrimPrefix(c.PURL, "pkg:nuget/") + " " + c.Scope)
			if v := c.Properties["dotnet:constraint"]; v != "" {
				x += " " + v
			}
			got = append(got, x)
		}
	}
	return part, got, err
}

func equal(t *testing.T, got []string, err error, want ...string) {
	t.Helper()
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %q, %v\nwant %q", got, err, want)
	}
}

func TestLibraries(t *testing.T) {
	sum := base64.StdEncoding.EncodeToString(make([]byte, 64))
	doc := "\xef\xbb\xbf" + `{"runtimeTarget": {"name": ".NETCoreApp,Version=v8.0"}, "libraries": {
		"App/1.0.0": {"type": "project", "sha512": ""}, "Assembly/4.0.0.0": {"type": "reference"},
		"Newtonsoft.Json/12.0.3": {"type": "package", "serviceable": true, "sha512": "sha512-` + sum + `"},
		"runtimepack.Microsoft.NETCore.App.Runtime.linux-x64/8.0.4": {"type": "runtimepack", "sha512": "?"}, "odd": {"type": "package"}}}`
	for _, name := range []string{"publish/App.deps.json", "obj/project.assets.json"} {
		part, got, err := run(t, name, doc, nil)
		equal(t, got, err, "Newtonsoft.Json@12.0.3", "Microsoft.NETCore.App.Runtime.linux-x64@8.0.4")
		if h := part.Components[0].Hashes["SHA-512"]; h != strings.Repeat("0", 128) || part.Components[1].Hashes != nil {
			t.Errorf("hash %q", h)
		}
	}
}

func TestLock(t *testing.T) {
	_, got, err := run(t, "packages.lock.json", `{"version": 2, "dependencies": {
		"net8.0": {"Serilog": {"type": "Direct", "requested": "[3.1.1, )", "resolved": "3.1.1", "contentHash": "x"}, "shared": {"type": "Project"}, "System.Memory": {"type": "Transitive", "resolved": "4.5.5"}},
		"net6.0": {"Serilog": {"type": "Direct", "resolved": "3.1.1"}, "System.Memory": {"type": "CentralTransitive", "resolved": "4.5.4"}}}}`, nil)
	equal(t, got, err, "Serilog@3.1.1", "System.Memory@4.5.4", "System.Memory@4.5.5")
}

func TestConfig(t *testing.T) {
	_, got, err := run(t, "packages.config", `<?xml version="1.0" encoding="windows-1252"?>
<packages><package id="jQuery" version="3.4.1" targetFramework="net472" /><package id="StyleCop" version="6.2.0" developmentDependency="true" /><package version="1" /></packages>`, nil)
	equal(t, got, err, "jQuery@3.4.1", "StyleCop@6.2.0 excluded")
}

func TestSpec(t *testing.T) {
	part, got, err := run(t, "x.nupkg!/Serilog.nuspec", `<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>Serilog</id><version>3.1.1</version><license type="expression">Apache-2.0</license></metadata></package>`, nil)
	equal(t, got, err, "Serilog@3.1.1")
	if l := part.Components[0].Licenses; !slices.Equal(l, []string{"Apache-2.0"}) {
		t.Errorf("licenses %v", l)
	}
	_, got, err = run(t, "a.nuspec", `<package><metadata><id>$id$</id><version>$version$</version></metadata></package>`, nil)
	equal(t, got, err)
}

const projectFile = `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><SerilogVersion> 3.1.1 </SerilogVersion></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Serilog" Version="$(serilogversion)" />
    <PackageReference Include="Dapper"><Version>[2.1.0]</Version></PackageReference>
    <PackageReference Include="Floating" Version="1.*" />
    <PackageReference Include="Range" Version="[1.0,2.0)" />
    <PackageReference Include="Unknown" Version="$(Elsewhere)" />
    <PackageReference Include="Central" />
    <PackageReference Include="Overridden" VersionOverride="9.0.0" />
    <PackageReference Include="Nowhere" />
    <PackageReference Include="Analyzer" Version="1.0.0" PrivateAssets="All" />
    <PackageReference Include="Tool" Version="1.0.0-beta.1"><PrivateAssets>all</PrivateAssets></PackageReference>
    <PackageReference Update="Serilog" Version="1.0.0" />
    <PackageReference Include="$(Name)" Version="1.0.0" />
  </ItemGroup>
</Project>`

func TestProject(t *testing.T) {
	props := "\xef\xbb\xbf" + `<Project><PropertyGroup><V>5.0.0</V></PropertyGroup><ItemGroup><PackageVersion Include="central" Version="$(V)" /><PackageVersion Include="Overridden" Version="1.0.0" />
		<GlobalPackageReference Include="Everywhere" Version="7.0.0" /></ItemGroup></Project>`
	for _, name := range []string{"src/web/Web.csproj", "src/web/Web.fsproj", "src/web/Web.vbproj"} {
		part, got, err := run(t, name, projectFile, map[string]string{"src/Directory.Packages.props": props, "Directory.Packages.props": "<farther"})
		equal(t, got, err, "Serilog@3.1.1", "Dapper@2.1.0", "Floating 1.*", "Range [1.0,2.0)", "Unknown $(Elsewhere)", "Central@5.0.0", "Overridden@9.0.0", "Nowhere",
			"Analyzer@1.0.0 excluded", "Tool@1.0.0-beta.1 excluded", "Everywhere@7.0.0 excluded")
		if c := part.Components[0]; c.Identified.Method != model.IDManifest || c.Identified.Confidence <= part.Components[2].Identified.Confidence {
			t.Errorf("%+v", c.Identified)
		}
	}
	// What NuGet resolved says more than the project.
	for _, better := range []string{"web/packages.lock.json", "web/obj/project.assets.json"} {
		_, got, err := run(t, "web/Web.csproj", projectFile, map[string]string{better: "{}"})
		equal(t, got, err)
	}
	if _, _, err := run(t, "web/Web.csproj", projectFile, map[string]string{"Directory.Packages.props": "<Project"}); err == nil || !strings.Contains(err.Error(), central) {
		t.Errorf("damaged central versions: %v", err)
	}
}

func TestInvalid(t *testing.T) {
	for _, name := range []string{"a.deps.json", "packages.lock.json", "packages.config", "a.csproj", "a.nuspec"} {
		if _, _, err := run(t, name, "<{", nil); err == nil || !strings.Contains(err.Error(), "parsing "+name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, name := range []string{"package.json", "a.dll", "a.sln"} {
		if (cataloger{}).Match(plugin.FileInfo{Path: name}) {
			t.Errorf("%s matches", name)
		}
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
