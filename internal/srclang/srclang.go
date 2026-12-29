// Package srclang recognizes the files of source code: their language, the tests and the
// copies of the dependencies.
package srclang

import (
	"path"
	"slices"
	"strings"
)

// Languages, as people read them.
const (
	Java       = "Java"
	Kotlin     = "Kotlin"
	Scala      = "Scala"
	Go         = "Go"
	Python     = "Python"
	JavaScript = "JavaScript"
	TypeScript = "TypeScript"
	CSharp     = "C#"
	C          = "C/C++"
	PHP        = "PHP"
	Rust       = "Rust"
	Ruby       = "Ruby"
	Swift      = "Swift"
	ObjectiveC = "Objective-C"
	Dart       = "Dart"
	Elixir     = "Elixir"
)

var extensions = map[string]string{
	".java": Java, ".kt": Kotlin, ".kts": Kotlin, ".scala": Scala, ".go": Go, ".py": Python, ".pyw": Python,
	".js": JavaScript, ".mjs": JavaScript, ".cjs": JavaScript, ".jsx": JavaScript, ".vue": JavaScript,
	".ts": TypeScript, ".mts": TypeScript, ".cts": TypeScript, ".tsx": TypeScript,
	".cs": CSharp, ".c": C, ".h": C, ".cc": C, ".cpp": C, ".cxx": C, ".hpp": C, ".hh": C, ".hxx": C,
	".php": PHP, ".rs": Rust, ".rb": Ruby, ".swift": Swift, ".m": ObjectiveC, ".mm": ObjectiveC, ".dart": Dart, ".ex": Elixir,
}

// Of returns the language of a file, or "".
func Of(name string) string {
	if n := strings.ToLower(name); strings.HasSuffix(n, ".d.ts") || strings.HasSuffix(n, ".d.mts") || strings.HasSuffix(n, ".d.cts") {
		return "" // only declarations
	}
	return extensions[strings.ToLower(path.Ext(name))]
}

var (
	testDirs = []string{"test", "tests", "testing", "__tests__", "__mocks__", "testdata", "spec", "specs", "e2e", "androidtest", "fixtures", "__fixtures__", "test-fixtures", "testfixtures"}
	depDirs  = []string{"node_modules", "bower_components", "site-packages", "dist-packages", "vendor", "third_party", "third-party", ".venv", "venv", "gems"}
)

func inside(file string, dirs []string) bool {
	parts := strings.Split(strings.ToLower(path.Dir(file)), "/")
	return slices.ContainsFunc(parts, func(p string) bool { return slices.Contains(dirs, p) })
}

// Test tells whether a file is a test, that nobody ships.
func Test(file string) bool {
	if inside(file, testDirs) || strings.Contains(strings.ToLower(path.Dir(file)), ".tests") {
		return true
	}
	base := path.Base(file)
	stem := strings.TrimSuffix(base, path.Ext(base))
	lower := strings.ToLower(stem)
	switch Of(base) {
	case Java, Kotlin, Scala, CSharp, PHP:
		return strings.HasSuffix(stem, "Test") || strings.HasSuffix(stem, "Tests") || strings.HasSuffix(stem, "IT")
	case JavaScript, TypeScript:
		return strings.HasSuffix(lower, ".test") || strings.HasSuffix(lower, ".spec") || strings.HasSuffix(lower, ".min.test")
	case Python:
		return strings.HasPrefix(lower, "test_") || strings.HasSuffix(lower, "_test") || lower == "conftest"
	}
	return strings.HasSuffix(lower, "_test") || strings.HasSuffix(lower, "_tests") || lower == "tests" || strings.HasSuffix(lower, "_spec")
}

// Dependency tells whether a file is a copy of the code of someone else: a package installed
// by a package manager, or the standard library of an interpreter.
func Dependency(file string) bool {
	return inside(file, depDirs) || strings.Contains(file, "lib/python") || strings.Contains(file, "lib/ruby/") || strings.Contains(file, "usr/include/") || strings.Contains(file, "usr/share/")
}
