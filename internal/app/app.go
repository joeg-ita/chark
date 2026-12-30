// Package app is the only composition point: it registers the built-in plugins and
// activates them according to the configuration.
package app

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/internal/extplugin"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/plugins/analyze/goreach"
	"github.com/joeg-ita/chark/plugins/analyze/pqc"
	"github.com/joeg-ita/chark/plugins/catalog/cocoapods"
	"github.com/joeg-ita/chark/plugins/catalog/cpp"
	"github.com/joeg-ita/chark/plugins/catalog/dart"
	"github.com/joeg-ita/chark/plugins/catalog/dotnet"
	"github.com/joeg-ita/chark/plugins/catalog/ghactions"
	"github.com/joeg-ita/chark/plugins/catalog/golang"
	"github.com/joeg-ita/chark/plugins/catalog/hex"
	"github.com/joeg-ita/chark/plugins/catalog/java"
	"github.com/joeg-ita/chark/plugins/catalog/npm"
	"github.com/joeg-ita/chark/plugins/catalog/ospkg"
	"github.com/joeg-ita/chark/plugins/catalog/php"
	"github.com/joeg-ita/chark/plugins/catalog/python"
	"github.com/joeg-ita/chark/plugins/catalog/ruby"
	"github.com/joeg-ita/chark/plugins/catalog/rust"
	"github.com/joeg-ita/chark/plugins/catalog/swiftpm"
	"github.com/joeg-ita/chark/plugins/crypto/cryptoconfig"
	"github.com/joeg-ita/chark/plugins/crypto/gosymbols"
	"github.com/joeg-ita/chark/plugins/crypto/javabytecode"
	"github.com/joeg-ita/chark/plugins/crypto/knownlibs"
	"github.com/joeg-ita/chark/plugins/crypto/material"
	"github.com/joeg-ita/chark/plugins/crypto/sourcecode"
	"github.com/joeg-ita/chark/plugins/report/cyclonedx"
	"github.com/joeg-ita/chark/plugins/report/html"
	"github.com/joeg-ita/chark/plugins/report/native"
	"github.com/joeg-ita/chark/plugins/report/openvex"
	"github.com/joeg-ita/chark/plugins/report/sarif"
	"github.com/joeg-ita/chark/plugins/report/spdx"
	"github.com/joeg-ita/chark/plugins/report/table"
	"github.com/joeg-ita/chark/plugins/source/dir"
	"github.com/joeg-ita/chark/plugins/source/file"
)

// builtin are the plugins compiled into chark. A new plugin is added here.
var builtin = []struct {
	name    string
	factory plugin.Factory
	info    plugin.Info
}{
	{dir.Name, dir.Factory, plugin.Info{Description: "directory on disk", DefaultEnabled: true}},
	{file.Name, file.Factory, plugin.Info{Description: "single file: artifact, archive or manifest", DefaultEnabled: true}},
	{java.Name, java.Factory, plugin.Info{Description: "jar/war/ear (nested and shaded), pom.xml, gradle.lockfile", DefaultEnabled: true}},
	{golang.Name, golang.Factory, plugin.Info{Description: "Go binaries (buildinfo) and go.mod", DefaultEnabled: true}},
	{python.Name, python.Factory, plugin.Info{Description: "dist-info/egg-info, wheels, requirements, poetry/uv/Pipfile locks, pyproject.toml, setup.py", DefaultEnabled: true}},
	{npm.Name, npm.Factory, plugin.Info{Description: "the locks of npm, Yarn, pnpm, Bun and Deno, node_modules, package.json", DefaultEnabled: true}},
	{dotnet.Name, dotnet.Factory, plugin.Info{Description: ".deps.json, packages.lock.json, packages.config, projects, .nuspec, assemblies", DefaultEnabled: true}},
	{rust.Name, rust.Factory, plugin.Info{Description: "Cargo.lock, Cargo.toml and Rust binaries", DefaultEnabled: true}},
	{php.Name, php.Factory, plugin.Info{Description: "composer.lock, installed.json and composer.json", DefaultEnabled: true}},
	{ruby.Name, ruby.Factory, plugin.Info{Description: "Gemfile.lock, Gemfile, gemspec, installed gems and .gem files", DefaultEnabled: true}},
	{dart.Name, dart.Factory, plugin.Info{Description: "Dart and Flutter: pubspec.lock", DefaultEnabled: true}},
	{cocoapods.Name, cocoapods.Factory, plugin.Info{Description: "libraries for Apple systems: Podfile.lock", DefaultEnabled: true}},
	{swiftpm.Name, swiftpm.Factory, plugin.Info{Description: "Swift Package Manager and Xcode: Package.resolved", DefaultEnabled: true}},
	{hex.Name, hex.Factory, plugin.Info{Description: "Elixir and Erlang: mix.lock, rebar.lock", DefaultEnabled: true}},
	{ghactions.Name, ghactions.Factory, plugin.Info{Description: "actions used by the workflows of GitHub", DefaultEnabled: true}},
	{ospkg.Name, ospkg.Factory, plugin.Info{Description: "packages of Linux distributions: dpkg, apk, RPM", DefaultEnabled: true}},
	{cpp.Name, cpp.Factory, plugin.Info{Description: "C and C++: Conan and vcpkg", DefaultEnabled: true}},
	{javabytecode.Name, javabytecode.Factory, plugin.Info{Description: "cryptography used by compiled Java classes", DefaultEnabled: true}},
	{gosymbols.Name, gosymbols.Factory, plugin.Info{Description: "cryptography linked in Go binaries", DefaultEnabled: true}},
	{sourcecode.Name, sourcecode.Factory, plugin.Info{Description: "cryptography that source code asks of its libraries", DefaultEnabled: true}},
	{material.Name, material.Factory, plugin.Info{Description: "certificates, keys and keystores (PEM, DER, SSH, PKCS #12, JKS)", DefaultEnabled: true}},
	{cryptoconfig.Name, cryptoconfig.Factory, plugin.Info{Description: "TLS and SSH settings of servers and applications", DefaultEnabled: true}},
	{knownlibs.Name, knownlibs.Factory, plugin.Info{Description: "algorithms offered by known cryptographic libraries", DefaultEnabled: true}},
	{pqc.Name, pqc.Factory, plugin.Info{Description: "readiness for post-quantum cryptography and migration plan", DefaultEnabled: true}},
	{goreach.Name, goreach.Factory, plugin.Info{Description: "vulnerable functions linked in Go binaries, or not there", DefaultEnabled: true}},
	{openvex.Name, openvex.Factory, plugin.Info{Description: "OpenVEX document", DefaultEnabled: true}},
	{html.Name, html.Factory, plugin.Info{Description: "report for people in a single HTML file", DefaultEnabled: true}},
	{native.Name, native.Factory, plugin.Info{Description: "chark-json: the complete scan graph", DefaultEnabled: true}},
	{table.Name, table.Factory, plugin.Info{Description: "human-readable table", DefaultEnabled: true}},
	{cyclonedx.Name, cyclonedx.Factory, plugin.Info{Description: "CycloneDX 1.7 JSON and XML: the SBOM with the cryptography, or the CBOM alone", DefaultEnabled: true}},
	{sarif.Name, sarif.Factory, plugin.Info{Description: "SARIF 2.1.0: the vulnerabilities, for code scanning tools", DefaultEnabled: true}},
	{spdx.Name, spdx.Factory, plugin.Info{Description: "SPDX 2.3 JSON", DefaultEnabled: true}},
}

// NewPlugins returns a registry with the built-in plugins registered (not yet active).
func NewPlugins() *plugin.Registry {
	reg := plugin.NewRegistry()
	for _, b := range builtin {
		if err := reg.Register(b.name, b.factory, b.info); err != nil {
			panic(err) // a programming error: two built-ins with the same name
		}
	}
	return reg
}

// Selection is the choice of plugins that overrides the configuration, such as that of a project.
type Selection struct {
	// Enable activates plugins disabled by default or in the configuration.
	Enable []string
	// Disable deactivates plugins.
	Disable []string
}

// Activate activates the plugins: the default of each plugin, then plugins.<name>.enabled
// of the configuration, then the selection.
func Activate(reg *plugin.Registry, cfg *config.Config, sel Selection, logger *slog.Logger) error {
	var errs []error
	for n, c := range cfg.Plugins {
		ext, ok := c[extplugin.Key]
		if !ok {
			continue
		}
		if _, _, err := extplugin.Parse(ext); err != nil {
			errs = append(errs, fmt.Errorf("%s: plugins.%s: %w", cfg.Path, n, err))
		} else if err := reg.Register(n, extplugin.Factory(ext, cfg.PluginDir), plugin.Info{Description: "external", DefaultEnabled: true}); err != nil {
			errs = append(errs, fmt.Errorf("%s: plugins.%s: %w", cfg.Path, n, err))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	registered := reg.Registered()
	for _, n := range append(slices.Clone(sel.Enable), sel.Disable...) {
		if !slices.Contains(registered, n) {
			errs = append(errs, fmt.Errorf("unknown plugin %q (see chark plugin list)", n))
		}
	}
	for n := range cfg.Plugins {
		if !slices.Contains(registered, n) {
			errs = append(errs, fmt.Errorf("%s: plugins.%s: unknown plugin", cfg.Path, n))
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	for _, n := range registered {
		info, _ := reg.Info(n)
		on := cfg.PluginEnabled(n, info.DefaultEnabled)
		if slices.Contains(sel.Enable, n) {
			on = true
		}
		if slices.Contains(sel.Disable, n) {
			on = false
		}
		if !on {
			continue
		}
		if err := reg.Activate(n, cfg.PluginConfig(n), logger); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// NewEngine creates the scan engine.
func NewEngine(reg *plugin.Registry, cfg *config.Config, logger *slog.Logger) *engine.Engine {
	return engine.New(reg, cfg.Scan, logger)
}
