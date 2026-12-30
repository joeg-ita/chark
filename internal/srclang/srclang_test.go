package srclang

import "testing"

func TestLanguages(t *testing.T) {
	for name, want := range map[string]string{"a.py": Python, "A.JAVA": Java, "x/y.d.ts": "", "y.ts": TypeScript, "a.d.mts": "", "a.cs": CSharp, "README": "", "a.h": C, "a.exs": Elixir, "a.erl": Erlang, "a.mm": ObjectiveC} {
		if got := Of(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func TestTestsAndDependencies(t *testing.T) {
	for name, want := range map[string]bool{
		"src/test/java/A.java": true, "src/ATest.java": true, "src/Latest.java": false, "a_test.go": true, "test_a.py": true, "conftest.py": true, "contest.py": false,
		"a.spec.ts": true, "a.ts": false, "Acme.Tests/A.cs": true, "spec/a.rb": true, "a_spec.rb": true, "src/protest.rs": false, "src/tests.rs": true, "src/a_tests.rs": true,
		"pkg/fixtures/a/package-lock.json": true, "lib/__fixtures__/pom.xml": true, "src/fixture.go": false,
		"AppTests/A.swift": true, "App/LoginTests.swift": true, "App/Latest.m": false, "AppUITests/B.m": true, "AppTests/a.py": false, "integration_test/a.dart": true, "test/a_test.exs": true, "lib/a.ex": false,
	} {
		if Test(name) != want {
			t.Errorf("test: %s", name)
		}
	}
	for name, want := range map[string]bool{
		"node_modules/a/b.js": true, "app/vendor/x.php": true, "usr/lib/python3.12/hashlib.py": true, "usr/include/a.h": true, "src/a.js": false, "vendors/a.js": false,
		"Pods/A/a.m": true, "deps/plug/lib/plug.ex": true, "deps/a.c": false, "lib/deps.ex": false,
	} {
		if Dependency(name) != want {
			t.Errorf("dependency: %s", name)
		}
	}
}
