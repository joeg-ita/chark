package srclang

import "testing"

func TestEcosystem(t *testing.T) {
	for file, want := range map[string]string{"a.py": "pypi", "a.ts": "npm", "A.class": "maven", "A.kt": "maven", "a.go": "golang", "a.c": "", "a.txt": ""} {
		if got := Ecosystem(file); got != want {
			t.Errorf("%s = %q", file, got)
		}
	}
}

func TestManifest(t *testing.T) {
	for file, want := range map[string]bool{
		"package.json": true, "web/package.json": true, "api/Api.csproj": true, "x.gemspec": true, "web/package-lock.json": true, "web/index.js": false,
		"web/node_modules/a/package.json": false, "tests/app/package.json": false, "META-INF/maven/g/a/pom.xml": false,
	} {
		if Manifest(file) != want {
			t.Errorf("%s", file)
		}
	}
}

func TestModule(t *testing.T) {
	for at, want := range map[string]string{"pom.xml": "", "web/package.json": "web", "src.zip!/pom.xml": "src.zip", "src.zip!/web/package.json": "src.zip!/web"} {
		if got := Directory(at); got != want {
			t.Errorf("directory of %s = %q", at, got)
		}
	}
	modules := []string{"", "src.zip", "src.zip!/web", "web", "web/admin"}
	for at, want := range map[string]string{"a.py": "", "website/a.js": "", "web/a.js": "web", "web/admin/x/a.js": "web/admin", "src.zip!/a.js": "src.zip", "src.zip!/web/a.js": "src.zip!/web"} {
		if got := Module(modules, at); got != want {
			t.Errorf("module of %s = %q", at, got)
		}
	}
	for _, c := range []struct {
		module, at string
		want       bool
	}{
		{"web", "package-lock.json", true},               // the lock file of a workspace
		{"web", "node_modules/a/package.json", true},     // installed at the top
		{"web", "web/node_modules/a/package.json", true}, // and here
		{"web", "web/lib/package-lock.json", true},       // a directory without a manifest
		{"web", "web/admin/package-lock.json", false},    // another module
		{"web", "website/package-lock.json", false},      // a name that begins in the same way
		{"", "web/package-lock.json", false},             // the top does not see the modules
		{"", "libs/bcprov.jar", true},                    //
		{"src.zip!/web", "src.zip!/package-lock.json", true},
		{"web", "src.zip!/package-lock.json", false},
		{"", "app.war!/WEB-INF/lib/bcprov.jar", true},
	} {
		if got := Visible(modules, c.module, c.at); got != c.want {
			t.Errorf("%q sees %s = %v", c.module, c.at, got)
		}
	}
	if !Visible(nil, "", "web/package-lock.json") { // a scan of an earlier version
		t.Error("without modules everything is of the target")
	}
}
