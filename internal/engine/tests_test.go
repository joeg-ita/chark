package engine_test

import (
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/pkg/model"
)

// A copy that is only in the tests is not shipped; one that is elsewhere is.
func TestMarkTests(t *testing.T) {
	dir := t.TempDir()
	lock := func(name, version string) []byte {
		return []byte(`{"name":"x","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"x","version":"1.0.0"},"node_modules/` + name + `":{"version":"` + version + `"}}}`)
	}
	writeFile(t, dir, "app/package-lock.json", lock("lodash", "4.17.20"))
	writeFile(t, dir, "test/fixtures/a/package-lock.json", lock("minimist", "1.2.0"))
	writeFile(t, dir, "test/fixtures/b/package-lock.json", lock("lodash", "4.17.20"))
	for _, on := range []bool{true, false} {
		s := run(t, dir, func(c *config.Scan) { c.MarkTests = on })
		found := 0
		for _, c := range s.Components {
			if c.Name != "lodash" && c.Name != "minimist" {
				continue
			}
			found++
			want := on && strings.HasPrefix(c.Locations[0], "test/")
			if (c.Properties[model.PropTest] == "true") != want || (c.Scope == model.ScopeExcluded) != want {
				t.Errorf("mark_tests %v: %+v", on, c)
			}
		}
		if found != 3 {
			t.Errorf("mark_tests %v: %d components", on, found)
		}
	}
}
