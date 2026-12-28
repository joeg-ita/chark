package kb

import (
	_ "embed"
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed java.yaml
var javaYAML []byte

// JavaUse is what a member of a class of a Java library means.
type JavaUse struct {
	// Algs are the algorithms, if the member alone says them.
	Algs []Algorithm
	// Otherwise As says how to read a name, for Names: Name, or the argument at Arg.
	As, Name string
	Arg      int
	// Quiet is set if nothing is said when the argument is not known.
	Quiet bool
}

// javaMember is a value of java.yaml: a string is the algorithm.
type javaMember struct {
	Alg, As, Name string
	Arg           *int
	Quiet         bool
}

func (m *javaMember) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&m.Alg)
	}
	type plain javaMember
	return n.Decode((*plain)(m))
}

// javaLib is a library: the members by class. A class whose use alone means something has
// only the member "*".
type javaLib struct {
	root    string
	classes map[string]javaClassUse
}

type javaClassUse map[string]javaMember

func (c *javaClassUse) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*c = javaClassUse{"*": {Alg: n.Value}}
		return nil
	}
	return n.Decode((*map[string]javaMember)(c))
}

// javaLibs are the libraries by the first part of their root.
var javaLibs = map[string][]javaLib{}

func loadJava() error {
	var data map[string]map[string]javaClassUse
	if err := decode(javaYAML, &data); err != nil {
		return fmt.Errorf("java.yaml: %w", err)
	}
	for root, classes := range data {
		first, _, _ := strings.Cut(root, "/")
		javaLibs[first] = append(javaLibs[first], javaLib{root, classes})
	}
	for _, l := range javaLibs { // the most specific first
		slices.SortFunc(l, func(a, b javaLib) int {
			if n := len(b.root) - len(a.root); n != 0 {
				return n
			}
			return strings.Compare(a.root, b.root)
		})
	}
	return nil
}

// javaLibrary returns the library of a class and the rest of its name. The package can be
// another, if the library was copied.
func javaLibrary(class string) (javaLib, string, bool) {
	for from := 0; ; {
		first, _, more := strings.Cut(class[from:], "/")
		if !more {
			return javaLib{}, "", false
		}
		for _, l := range javaLibs[first] {
			if rest, ok := strings.CutPrefix(class[from:], l.root+"/"); ok {
				return l, rest, true
			}
		}
		from += len(first) + 1
	}
}

// JavaRoot returns the library that a class is part of, "" if it is not one of those that
// JavaAPI knows. What the code of a library names is what it offers, not what it uses.
func JavaRoot(class string) string {
	l, _, _ := javaLibrary(class)
	return l.root
}

// HasJavaAPI reports whether a compiled class may use one of the libraries of JavaAPI.
func HasJavaAPI(b []byte) bool {
	start := 0
	for i, c := range b {
		if c != '/' {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
				start = i + 1
			}
			continue
		}
		for _, l := range javaLibs[string(b[start:i])] {
			if end := start + len(l.root); end < len(b) && b[end] == '/' && string(b[start:end]) == l.root {
				return true
			}
		}
		start = i + 1
	}
	return false
}

// JavaAPI returns what a member of a class means: a method, a constant, "new" for a
// constructor. The parts of the class are divided by /, also those inside another.
func JavaAPI(class, member string) (JavaUse, bool) {
	class = strings.TrimSuffix(strings.TrimSuffix(strings.ReplaceAll(class, "$", "/"), "/"), "/Companion")
	l, name, ok := javaLibrary(class)
	if !ok {
		return JavaUse{}, false
	}
	c, ok := l.classes[name]
	if !ok { // an object inside a class, as in JwtAlgorithm.HS256
		if i := strings.LastIndexByte(name, '/'); i > 0 {
			if c, ok = l.classes[name[:i]]; ok {
				member = name[i+1:]
			}
		}
	}
	if !ok {
		if c, ok = l.classes["*"]; !ok {
			return JavaUse{}, false
		}
	}
	m, ok := c[member]
	if !ok {
		if m, ok = c["*"]; !ok {
			return JavaUse{}, false
		}
	}
	if m.Alg != "" {
		return JavaUse{Algs: findAll(strings.Fields(m.Alg))}, true
	}
	// Cipher suites and groups that come from the configuration are found there.
	u := JavaUse{As: m.As, Name: m.Name, Quiet: m.Quiet || m.As == APISuite || m.As == APIGroup}
	if m.Arg != nil {
		u.Arg = *m.Arg
		return u, true
	}
	if u.Name == "" {
		u.Name = member
	}
	return u, Known(u.As, u.Name)
}

// Known reports whether Names, or TLS, understand a name.
func Known(as, name string) bool {
	if as == APITLS {
		_, ok := TLS(name)
		return ok
	}
	return len(Names(as, name)) > 0
}

// JavaAny reports whether any member of a class of a library means something.
func JavaAny(class string) bool {
	l, name, _ := javaLibrary(class)
	_, ok := l.classes[name]["*"]
	return ok
}
