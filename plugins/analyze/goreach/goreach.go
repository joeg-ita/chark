// Package goreach looks in Go binaries for the functions that the advisories say are vulnerable,
// as govulncheck does with a binary. The linker drops the functions that nothing can call: if
// they are not there the binary is not affected. If they are, it may call them or not.
package goreach

import (
	"context"
	"hash/maphash"
	"log/slog"
	"slices"
	"strings"
	"sync"

	"github.com/joeg-ita/chark/internal/gobin"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "go-reachability"

// maxLinked is how many functions are reported for each component.
const maxLinked = 10

// Factory creates the plugin.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	if err := plugin.DecodeConfig(cfg, &struct{}{}); err != nil {
		return nil, err
	}
	return &analyzer{seed: maphash.MakeSeed(), binaries: map[string]*binary{}}, nil
}

// analyzer keeps the functions of the binaries from the visit to the analysis.
type analyzer struct {
	seed     maphash.Seed
	mu       sync.Mutex
	binaries map[string]*binary // by location
}

// binary has the hashes of the names, sorted: there can be hundreds of thousands of them.
type binary struct {
	names      []uint64
	thirdParty bool // a function of a module is there: the names are the real ones
}

func (*analyzer) Name() string  { return Name }
func (*analyzer) Offline() bool { return true }

// Match implements plugin.Cataloger.
func (*analyzer) Match(f plugin.FileInfo) bool { return gobin.Match(f) }

// Catalog implements plugin.Cataloger: it finds no components, only the functions.
func (a *analyzer) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	ra, _, err := in.ReaderAt()
	if err != nil {
		return nil, err
	}
	names, complete := gobin.Functions(ra)
	if !complete {
		return nil, nil // the absence of a function would say nothing
	}
	b := a.read(names)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.binaries[in.File().Location] = b
	return nil, nil
}

func (a *analyzer) read(names []string) *binary {
	b := &binary{}
	for _, n := range names {
		pkg := gobin.Package(n)
		if pkg == n {
			continue // made by the compiler
		}
		path := unescape(pkg)
		first, _, _ := strings.Cut(path, "/")
		b.thirdParty = b.thirdParty || strings.Contains(first, ".")
		b.names = append(b.names, a.hash(path))
		// "Type.Method.func1" says that Type.Method is there, even if it was inlined.
		rest := normalize(strings.TrimPrefix(gobin.Shorten(n), pkg+"."))
		for i := 0; i <= len(rest); i++ {
			if i == len(rest) || rest[i] == '.' || rest[i] == '-' {
				b.names = append(b.names, a.hash(path+"."+rest[:i]))
			}
		}
	}
	slices.Sort(b.names)
	b.names = slices.Clip(slices.Compact(b.names))
	return b
}

func (a *analyzer) hash(s string) uint64 { return maphash.String(a.seed, s) }

func (a *analyzer) has(b *binary, name string) bool {
	_, ok := slices.BinarySearch(b.names, a.hash(name))
	return ok
}

// normalize turns "(*Type).Method" into "Type.Method", as in the advisories.
func normalize(s string) string {
	return strings.NewReplacer("(*", "", "(", "", ")", "").Replace(s)
}

// unescape undoes what the compiler does to the last element of a path: "gopkg.in/yaml%2ev3".
func unescape(path string) string {
	return strings.NewReplacer("%2e", ".", "%25", "%", "%22", `"`).Replace(path)
}

// Requires implements plugin.Analyzer.
func (*analyzer) Requires() []string { return []string{"components", "vulnerabilities"} }

// Provides implements plugin.Analyzer.
func (*analyzer) Provides() []string { return []string{"reachability"} }

// Analyze implements plugin.Analyzer.
func (a *analyzer) Analyze(_ context.Context, s *model.Scan) error {
	mains := map[string]*model.Component{} // by location
	for _, c := range s.Components {
		if c.Ecosystem == "golang" && c.Type == model.TypeApplication {
			for _, l := range c.Locations {
				mains[l] = c
			}
		}
	}
	for _, v := range s.Vulnerabilities {
		for i := range v.Affects {
			x := &v.Affects[i]
			if c := s.Component(x.Component); c != nil && len(x.Imports) > 0 && x.Assessment == nil {
				a.assess(x, c, mains)
			}
		}
	}
	return nil
}

func (a *analyzer) assess(x *model.Affected, c *model.Component, mains map[string]*model.Component) {
	absent := len(c.Locations) > 0
	for _, l := range c.Locations {
		b, main := a.binaries[l], mains[l]
		if b == nil || c.Name != "stdlib" && !b.thirdParty {
			absent = false // a go.mod, or a binary whose names cannot be trusted
			continue
		}
		for _, imp := range x.Imports {
			if main != nil && (excluded(imp.GOOS, main.Properties["go:GOOS"]) || excluded(imp.GOARCH, main.Properties["go:GOARCH"])) {
				continue
			}
			if !a.has(b, imp.Path) {
				// The functions of the main package do not have its path.
				absent = absent && c != main
				continue
			}
			if len(imp.Symbols) == 0 {
				x.Linked, absent = append(x.Linked, imp.Path), false
			}
			for _, sym := range imp.Symbols {
				if name := imp.Path + "." + sym; a.has(b, name) {
					x.Linked, absent = append(x.Linked, name), false
				}
			}
		}
	}
	slices.Sort(x.Linked)
	x.Linked = slices.Compact(x.Linked)
	x.Linked = slices.Clip(x.Linked[:min(len(x.Linked), maxLinked)])
	if absent {
		x.Assessment = &model.Assessment{Status: model.StatusNotAffected, Justification: "vulnerable_code_not_present", Source: Name,
			Statement: "None of the vulnerable functions is in the binary: the linker keeps every function that can be called."}
	}
}

// excluded reports whether a problem is only on other systems than this, if it is known.
func excluded(only []string, system string) bool {
	return len(only) > 0 && system != "" && !slices.Contains(only, system)
}
