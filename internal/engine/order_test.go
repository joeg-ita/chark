package engine

import (
	"context"
	"github.com/joeg-ita/chark/internal/glob"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

type fakeAnalyzer struct {
	name               string
	requires, provides []string
}

func (f fakeAnalyzer) Name() string                               { return f.name }
func (f fakeAnalyzer) Requires() []string                         { return f.requires }
func (f fakeAnalyzer) Provides() []string                         { return f.provides }
func (f fakeAnalyzer) Analyze(context.Context, *model.Scan) error { return nil }

func TestOrderAnalyzers(t *testing.T) {
	in := []plugin.Analyzer{
		fakeAnalyzer{name: "a-report", requires: []string{"pqc", "reachability"}},
		fakeAnalyzer{name: "pqc", requires: []string{"crypto"}, provides: []string{"pqc"}},
		fakeAnalyzer{name: "reach", requires: []string{"vulnerabilities", "components"}, provides: []string{"reachability"}},
		fakeAnalyzer{name: "match", provides: []string{"vulnerabilities"}},
	}
	out, err := orderAnalyzers(in)
	if err != nil {
		t.Fatal(err)
	}
	pos := map[string]int{}
	for i, a := range out {
		pos[a.Name()] = i
	}
	if len(out) != 4 || pos["match"] > pos["reach"] || pos["reach"] > pos["a-report"] || pos["pqc"] > pos["a-report"] {
		t.Errorf("order = %v", pos)
	}
}

func TestOrderAnalyzersCycle(t *testing.T) {
	in := []plugin.Analyzer{
		fakeAnalyzer{name: "x", requires: []string{"y"}, provides: []string{"x"}},
		fakeAnalyzer{name: "y", requires: []string{"x"}, provides: []string{"y"}},
	}
	if _, err := orderAnalyzers(in); err == nil {
		t.Error("cycle not detected")
	}
}

func TestExcluded(t *testing.T) {
	pats := []string{".git", "node_modules/**", "*.min.js", "docs/*.md"}
	for p, want := range map[string]bool{
		".git": true, "a/.git": true, "node_modules": true, "node_modules/x/y.js": true,
		"src/app.min.js": true, "docs/readme.md": true, "docs/sub/readme.md": false, "src/main.go": false,
	} {
		if got := glob.Match(pats, p); got != want {
			t.Errorf("excluded(%q) = %v, want %v", p, got, want)
		}
	}
}
