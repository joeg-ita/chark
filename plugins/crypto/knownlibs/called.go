package knownlibs

import (
	"path"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
	"github.com/joeg-ita/chark/pkg/model"
)

// called says which component is what the code calls. A wrong library is worse than none: if
// more than one fits, or it has more versions, nothing is said.
func called(s *model.Scan) {
	l := &linker{components: map[string][]*model.Component{}, known: map[question]string{}}
	for _, c := range s.Components {
		if c.Name != "" {
			l.components[c.Ecosystem] = append(l.components[c.Ecosystem], c)
		}
	}
	for _, a := range s.CryptoAssets {
		for i := range a.Evidence {
			if e := &a.Evidence[i]; e.API != "" {
				e.Library = l.library(e.Location, e.API)
			}
		}
	}
}

type linker struct {
	components map[string][]*model.Component // by ecosystem
	known      map[question]string
}

// question is asked once for all the files of a directory.
type question struct{ dir, ecosystem, api string }

func (l *linker) library(location, api string) string {
	name := location[strings.LastIndex(location, model.LocationSep)+1:]
	q := question{path.Dir(location), srclang.Ecosystem(path.Base(name)), api}
	if len(l.components[q.ecosystem]) == 0 || q.ecosystem == "" {
		return ""
	}
	id, ok := l.known[q]
	if !ok {
		id = l.find(q, location)
		l.known[q] = id
	}
	return id
}

func (l *linker) find(q question, location string) string {
	var is func(c *model.Component) bool
	if q.ecosystem == "golang" {
		module := l.module(q.api)
		is = func(c *model.Component) bool { return module != "" && c.Name == module }
	} else {
		caller := kb.Called(q.ecosystem, q.api)
		if caller == nil {
			return ""
		}
		is = func(c *model.Component) bool { return caller.Has(c.Group, c.Name) }
	}
	var near []*model.Component
	nearest := -1
	for _, c := range l.components[q.ecosystem] {
		if !is(c) {
			continue
		}
		switch n := distance(c, location); {
		case n < 0 || n < nearest:
		case n > nearest:
			near, nearest = []*model.Component{c}, n
		default:
			near = append(near, c)
		}
	}
	var out *model.Component
	for _, c := range near {
		switch {
		case out == nil:
			out = c
		case c.Group != out.Group || c.Name != out.Name || c.Version != "" && out.Version != "" && c.Version != out.Version:
			return ""
		case out.Version == "" && c.Version != "" || c.Version == out.Version && c.ID < out.ID:
			out = c
		}
	}
	if out == nil {
		return ""
	}
	return out.ID
}

// module returns the longest name of a module of the scan that the name of a function of Go
// begins with. The packages of the standard library have no dot before the first slash.
func (l *linker) module(api string) string {
	first, _, _ := strings.Cut(api, "/")
	if !strings.Contains(first, ".") || !strings.Contains(api, "/") {
		return "stdlib"
	}
	for end := len(api); end > 0; end = strings.LastIndexAny(api[:end], "./") {
		if slices.ContainsFunc(l.components["golang"], func(c *model.Component) bool { return c.Name == api[:end] }) {
			return api[:end]
		}
	}
	return ""
}

// installed are the directories where the package managers put the libraries of the one above.
var installed = []string{"node_modules/", "vendor/"}

// archives are the files that are a library themselves: they serve the archive that they are in.
var archives = []string{".jar", ".aar", ".war", ".ear"}

// distance says how near to a file a component is: the length of the path that they share, -1 if
// the code cannot see it. A lock file serves its directory and those below, a jar the archive
// that has it, or its own classes if it was made of more libraries.
func distance(c *model.Component, location string) int {
	best := -1
	for _, at := range c.Locations {
		scope := path.Dir(at) + "/"
		if parent := model.ParentLocation(at); slices.Contains(archives, path.Ext(at)) {
			if strings.HasPrefix(location, at+model.LocationSep) {
				return len(at) + len(model.LocationSep)
			}
			if parent != "" {
				scope = parent + model.LocationSep
			}
		}
		for _, dir := range installed {
			if i := strings.LastIndex("/"+scope, "/"+dir); i >= 0 {
				scope = scope[:i]
			}
		}
		if scope == "./" {
			scope = ""
		}
		if strings.HasPrefix(location, scope) {
			best = max(best, len(scope))
		}
	}
	return best
}
