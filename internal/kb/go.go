package kb

import (
	_ "embed"
	"fmt"
	"path"
	"regexp"
	"strings"
)

//go:embed go.yaml
var goYAML []byte

// goMember is a form of the names of a package.
type goMember struct {
	Match, As, Alg string
	Name           string // what As reads, with the groups of Match; if missing, the first
	re             *regexp.Regexp
}

// golang is what go.yaml says; the paths are without the major version of the module.
var golang struct {
	Modules, Names, Packages, Functions map[string]string
	Members                             map[string][]*goMember
}

func loadGo() error {
	if err := decode(goYAML, &golang); err != nil {
		return fmt.Errorf("go.yaml: %w", err)
	}
	for pkg, members := range golang.Members {
		for _, m := range members {
			if m.Match == "" {
				m.Match = `^(\w+)$`
			}
			if m.Name == "" {
				m.Name = "$1"
			}
			re, err := regexp.Compile(m.Match)
			if err != nil {
				return fmt.Errorf("go.yaml: %s: %w", pkg, err)
			}
			m.re = re
		}
	}
	return nil
}

// goVersion is the major version in the path of a module.
var goVersion = regexp.MustCompile(`/v\d+(/|\.|$)`)

// goInVersion is that of gopkg.in.
var goInVersion = regexp.MustCompile(`^(gopkg\.in/(?:[^/.]+/)?[^/.]+)\.v\d+`)

// knownModule reports whether the API of a package of a Go module is known.
func knownModule(name string) bool {
	path := GoPath(name)
	if under(golang.Modules, name) || under(golang.Packages, path) || under(golang.Members, path) {
		return true
	}
	for f := range golang.Functions {
		if strings.HasPrefix(f, path+".") || strings.HasPrefix(f, path+"/") {
			return true
		}
	}
	return false
}

func under[T any](packages map[string]T, path string) bool {
	for p := range packages {
		if p == path || strings.HasPrefix(p, path+"/") {
			return true
		}
	}
	return false
}

// GoPath returns the name of a package, or of what is in it, without the major version of the
// module and with the main name of the module: the same API is known once.
func GoPath(name string) string {
	first, _, more := strings.Cut(name, "/")
	if !more || !strings.Contains(first, ".") {
		return name // the standard library
	}
	if strings.Contains(name, "%2e") { // as the compiler writes it
		name = strings.ReplaceAll(name, "%2e", ".")
	}
	if first == "gopkg.in" {
		name = goInVersion.ReplaceAllString(name, "$1")
	}
	if strings.Contains(name, "/v") {
		name = goVersion.ReplaceAllString(name, "$1")
	}
	for end := len(name); end > len(first); end = strings.LastIndexAny(name[:end], "./") {
		if to, ok := golang.Modules[name[:end]]; ok {
			return to + name[end:]
		}
	}
	return name
}

// GoName returns the name of a package from its path: what the source writes before a dot.
func GoName(pkg string) string {
	pkg = goInVersion.ReplaceAllString(pkg, "$1")
	pkg = goVersion.ReplaceAllString(pkg, "$1")
	if n, ok := golang.Names[pkg]; ok {
		return n
	}
	name := path.Base(pkg)
	for _, s := range []string{".go", "-go"} {
		name = strings.TrimSuffix(name, s)
	}
	return strings.TrimPrefix(name, "go-")
}

// Go returns the algorithms that a function or a constant of a package of Go means, with the
// path of the package: a function of a binary, or what the source names. Type arguments are
// ignored.
func Go(name string) []Algorithm {
	if i := strings.IndexByte(name, '['); i > 0 {
		name = name[:i]
	}
	name = GoPath(name)
	if n, ok := golang.Functions[name]; ok {
		return findAll(strings.Fields(n))
	}
	slash := strings.LastIndexByte(name, '/')
	// The initialization of a package is linked also if nothing else is used.
	if last := name[slash+1:]; strings.HasSuffix(last, ".init") || strings.Contains(last, ".init.") || strings.HasPrefix(name, "type:") {
		return nil
	}
	for end := strings.LastIndexByte(name, '.'); end > slash; end = strings.LastIndexByte(name[:end], '.') {
		pkg := name[:end]
		member, _, _ := strings.Cut(name[end+1:], ".") // what comes after is a method, or inside it
		if n, ok := golang.Packages[pkg]; ok && !goError.MatchString(member) {
			return findAll(strings.Fields(n))
		}
		for _, m := range golang.Members[pkg] {
			if out := m.read(member); out != nil {
				return out
			}
		}
	}
	return nil
}

// goError is the name of an error: it is not a use of what the package does.
var goError = regexp.MustCompile(`^Err[A-Z]`)

func (m *goMember) read(name string) []Algorithm {
	found := m.re.FindStringSubmatchIndex(name)
	if found == nil {
		return nil
	}
	if m.Alg != "" {
		return findAll(strings.Fields(m.Alg))
	}
	return Names(m.As, string(m.re.ExpandString(nil, m.Name, name, found)))
}
