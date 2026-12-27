package glob

import "testing"

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		want          bool
	}{
		{".git", ".git", true}, {".git", "a/.git", true}, {".git", "a/.gitignore", false},
		{"*.log", "a/b/x.log", true}, {"vendor/**", "vendor", true}, {"vendor/**", "vendor/a/b", true}, {"vendor/**", "vendored", false},
		{"vendor/**", "a/vendor/b", false}, {"a/*.txt", "a/b.txt", true}, {"a/*.txt", "a/b/c.txt", false}, {"[", "x", false},
	} {
		if got := Match([]string{"unrelated", c.pattern}, c.path); got != c.want {
			t.Errorf("%q on %q = %v", c.pattern, c.path, got)
		}
	}
	if Match(nil, "a") {
		t.Error("no patterns")
	}
}
