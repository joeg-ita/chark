package sourcecode

import (
	"regexp"
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
)

// jvm reads the imports of Java, Kotlin and Scala:
//
//	import a.b.C;  import static a.b.C.d;  import a.b.C as D
//	import a.b.{C, D => E, _}, c.d
func (f *file) jvm(i int) int {
	if !f.is(i, "import") {
		return i
	}
	end := f.line(i)
	for k := i + 1; k < end; k++ {
		if t := f.at(k); f.is(k, "static") || t.path == "" {
			continue
		}
		prefix := f.at(k).path
		k = f.at(k).end
		if f.is(k, ".") && f.is(k+1, "{") {
			last := f.closing(k + 1)
			for k += 2; k < last-1; k++ {
				if t := f.at(k); f.is(k, "_") || f.is(k, "*") {
					f.all = append(f.all, prefix)
				} else if t.kind == ident {
					k = f.named(k, prefix+"."+t.text)
				}
			}
			end = max(end, last)
			continue
		}
		if all, ok := strings.CutSuffix(prefix, "._"); ok || f.is(k, ".") && f.is(k+1, "*") {
			f.all = append(f.all, all)
			k++
			continue
		}
		k = f.named(k-1, prefix)
	}
	return end
}

// named adds an import that ends at k, with another name if there is one. It returns the
// index of the last token.
func (f *file) named(k int, full string) int {
	if (f.is(k+1, "as") || f.is(k+1, "=>")) && f.at(k+2).kind == ident {
		f.aliases[f.at(k+2).text] = full
		return k + 2
	}
	f.aliases[full[strings.LastIndexByte(full, '.')+1:]] = full
	return k
}

// javaClass divides a full name in the class of a library that is known, up to the first
// name with a capital letter, and the rest. The parts of the class are divided by /.
func javaClass(full string) (string, []string) {
	parts := strings.Split(full, ".")
	for i, p := range parts {
		if p != "" && p[0] >= 'A' && p[0] <= 'Z' {
			if class := strings.Join(parts[:i+1], "/"); kb.JavaRoot(class) != "" {
				return class, parts[i+1:]
			}
			break
		}
	}
	return "", nil
}

// words that can be between the name of a class and another, or before it.
var notVariables = []string{"extends", "implements", "instanceof", "with", "is", "as", "in", "permits", "throws", "if", "for", "yield", "to", "match"}

// variables finds the names of the variables whose type is a class of a library: what is
// called on them is a method of the class. A name with two types has none.
func (f *file) variables() map[string]string {
	out := map[string]string{}
	set := func(t token, class string) {
		if t.kind != ident || slices.Contains(notVariables, t.text) || f.aliases[t.text] != "" {
			return
		}
		if old, ok := out[t.text]; ok && old != class {
			class = ""
		}
		out[t.text] = class
	}
	for i := 0; i < len(f.tokens); i++ {
		t := f.tokens[i]
		if t.path == "" || f.skip[i] {
			continue
		}
		for _, full := range f.resolve(t.path) {
			class, rest := javaClass(full)
			if class == "" || slices.ContainsFunc(rest, func(s string) bool { return s[0] < 'A' || s[0] > 'Z' }) {
				continue
			}
			class = strings.Join(append([]string{class}, rest...), "/")
			k := i - 1
			if f.is(k, "new") {
				k--
			}
			switch {
			case f.is(k, "=") && f.is(t.end, "("):
				if f.is(k-2, ":") { // val x: T = T()
					k -= 2
				}
				set(f.at(k-1), class)
			case k == i-1 && f.is(k, ":"):
				set(f.at(k-1), class)
			case k == i-1:
				set(f.at(t.end), class)
			}
		}
	}
	return out
}

// getter is a method that only reads what is in an object.
var getter = regexp.MustCompile(`^get[A-Z]`)

// javaUse returns what the name at i means in a library for Java.
func (m *matcher) javaUse(i int) (string, rule, bool) {
	t := m.tokens[i]
	call := m.is(t.end, "(") || m.is(t.end, "<")
	first, rest, _ := strings.Cut(t.path, ".")
	if class := m.variable[first]; class != "" && call && rest != "" && !strings.Contains(rest, ".") {
		if r, ok := javaRule(class, rest); ok && !getter.MatchString(rest) {
			return t.path, r, true
		}
		return "", rule{}, false
	}
	for _, full := range m.resolve(t.path) {
		class, rest := javaClass(full)
		if class == "" {
			continue
		}
		for len(rest) > 0 {
			if r, ok := javaRule(class, rest[0]); ok {
				return full, r, true
			}
			class, rest = class+"/"+rest[0], rest[1:]
		}
		if call { // new C(), or C() of Kotlin and Scala
			if r, ok := javaRule(class, "new"); ok {
				return full, r, true
			}
			continue
		}
		// In Kotlin an object is used by its name alone.
		if m.syntax != srclang.Kotlin || m.is(i-1, ":") || m.at(t.end).kind == ident {
			continue
		}
		for _, member := range []string{"INSTANCE", "Companion"} {
			if r, ok := javaRule(class, member); ok && !kb.JavaAny(class) {
				return full, r, true
			}
		}
	}
	return "", rule{}, false
}

// javaRule returns the rule of a member of a class.
func javaRule(class, member string) (rule, bool) {
	u, ok := kb.JavaAPI(class, member)
	if !ok {
		return rule{}, false
	}
	switch {
	case u.Algs != nil:
		return rule{found: u.Algs}, true
	case u.Name == "":
		return rule{As: u.As, Arg: &u.Arg, Quiet: u.Quiet}, true
	case u.As == kb.APITLS:
		return rule{TLS: u.Name}, true
	}
	return rule{found: kb.Names(u.As, u.Name)}, true
}
