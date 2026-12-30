package srclang

import (
	"path"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/pkg/model"
)

// manifests are the files that begin a module of a project, for the tool that builds it. A
// lock file does too: the manifest may not be in the target.
var manifests = []string{"package.json", "pom.xml", "build.gradle", "build.gradle.kts", "build.sbt", "go.mod", "pyproject.toml", "setup.py", "setup.cfg", "requirements.txt",
	"Pipfile", "Cargo.toml", "composer.json", "Gemfile", "pubspec.yaml", "Package.swift", "Podfile", "mix.exs", "rebar.config", "CMakeLists.txt", "conanfile.txt", "conanfile.py", "vcpkg.json",
	"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Pipfile.lock", "Cargo.lock", "composer.lock", "Gemfile.lock"}

var manifestExts = []string{".csproj", ".fsproj", ".vbproj", ".gemspec"}

// Manifest reports whether a file says that its directory is a module of the project. A copy of a
// dependency and the example of a test are not, nor is what Maven writes in a jar.
func Manifest(file string) bool {
	return (slices.Contains(manifests, path.Base(file)) || slices.Contains(manifestExts, path.Ext(file))) &&
		!Dependency(file) && !Test(file) && !strings.Contains("/"+file, "/META-INF/")
}

// Directory returns the directory of a location, which is an archive if the file is at its top;
// empty for the top of the target.
func Directory(location string) string {
	i := strings.LastIndexAny(location, "/")
	if i < 0 {
		return ""
	}
	return strings.TrimSuffix(location[:i], strings.TrimSuffix(model.LocationSep, "/"))
}

// Under reports whether a location is in a directory, or in an archive.
func Under(location, dir string) bool {
	return dir == "" || strings.HasPrefix(location, dir+"/") || strings.HasPrefix(location, dir+model.LocationSep)
}

// Module returns the nearest of the modules that a file is in, empty for the target itself.
func Module(modules []string, location string) string {
	out := ""
	for _, m := range modules {
		if len(m) > len(out) && Under(location, m) {
			out = m
		}
	}
	return out
}

// installed are the directories where the package managers put the libraries of the one above.
var installed = []string{"node_modules/", "vendor/"}

// archives are the files that are a library themselves: they serve the archive that they are in.
var archives = []string{".jar", ".aar", ".war", ".ear"}

// Scope returns the beginning of the locations of the files that can use a library found at a
// location: a lock file serves its directory and those below, a jar the archive that has it.
func Scope(at string) string {
	scope := path.Dir(at) + "/"
	if parent := model.ParentLocation(at); parent != "" && slices.Contains(archives, path.Ext(at)) {
		scope = parent + model.LocationSep
	}
	for _, dir := range installed {
		if i := strings.LastIndex("/"+scope, "/"+dir); i >= 0 {
			scope = scope[:i]
		}
	}
	if scope == "./" {
		return ""
	}
	return scope
}

// Visible reports whether the code of a module can use a library found at a location: it is
// installed for the module, or above it. What another module has is only of that one.
func Visible(modules []string, module, at string) bool {
	scope := Scope(at)
	return strings.HasPrefix(module+"/", scope) || strings.HasPrefix(module+model.LocationSep, scope) || Module(modules, scope) == module
}
