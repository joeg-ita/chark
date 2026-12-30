package sourcecode

import (
	"fmt"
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
		// new C(), or C() of Kotlin and Scala. A class that extends C is used as C.
		if call || m.is(i-1, "extends") && m.is(i-3, "class") {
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

// javaCandidate returns the algorithms of a text that a service of the Java API can take, in a
// file where the name comes at run time.
func (m *matcher) javaCandidate(as, name string) []kb.Algorithm {
	service := strings.TrimPrefix(as, kb.APIJava)
	switch service {
	case "SSLContext", "SecureRandom", "KeyTemplates":
		return nil
	}
	if !javaPlain.MatchString(name) {
		return nil
	}
	if service == "Cipher" && !strings.Contains(name, "Wrap") && !strings.HasPrefix(name, "ChaCha20") {
		service = "KeyGenerator" // the mode can be added later: it is not the default one
	}
	return kb.JavaKnown(service, name)
}

// javaPlain are the names of the Java API that are not also words.
var javaPlain = regexp.MustCompile(`^(?:MD[245]|SHA-?\d+(?:[-/]\d+)?|(?:HMAC|Hmac|hmac)\w[\w/-]*|AES(?:Wrap)?|DES|DESede|Blowfish|RC[24]|ARCFOUR|ChaCha20(?:-Poly1305)?|RSA|DSA|EC|ECDSA|ECDH|XDH|X25519|X448|Ed25519|Ed448|EdDSA|DH|DiffieHellman|RSASSA-PSS|ML-(?:KEM|DSA)(?:-\d+)?)$`)

// javaNames adds the names of the Java API whose use is not known: they are given to the code
// of the project, and from there to the API. A name that is only compared is not used.
func (m *matcher) javaNames() {
	if m.language != srclang.Java {
		return
	}
	for i, t := range m.tokens {
		if t.kind != str || t.dynamic || m.skip[i] || m.used[token{text: t.text, line: t.line}] {
			continue
		}
		if m.is(i-1, "case") || m.is(i-1, "==") || m.is(i+1, "==") || m.is(i+1, "=>") || m.is(i+1, "->") {
			continue
		}
		if prev := m.at(i - 2).text; m.is(i-1, "(") && strings.HasPrefix(prev, "equals") || strings.HasPrefix(m.at(i+2).text, "equals") && m.is(i+1, ".") {
			continue
		}
		for _, a := range kb.JavaName(t.text) {
			m.add(a.Asset(), t.line, fmt.Sprintf("%q, a name of the Java API", t.text), "")
		}
	}
}

// text returns the value of an expression of Java and Kotlin that is made only of strings,
// constants of the file and of the libraries, and sums of them. If only the beginning is known it
// returns that, and false.
func (m *matcher) text(s span, depth int) (string, bool) {
	if m.language != srclang.Java || s.from >= s.to || depth > 5 {
		return "", false
	}
	var out strings.Builder
	for k := s.from; k < s.to; k++ {
		t := m.tokens[k]
		switch {
		case (k-s.from)%2 == 1 && t.path == "":
			if !m.is(k, "+") {
				return "", false
			}
			continue
		case t.kind == str && t.raw != "":
			last := 0
			for _, at := range inserts.FindAllStringIndex(t.raw, -1) {
				v, ok := m.constantText(strings.Trim(t.raw[at[0]:at[1]], "${}"), k, depth)
				out.WriteString(t.raw[last:at[0]] + v)
				if last = at[1]; !ok {
					return out.String(), false
				}
			}
			out.WriteString(t.raw[last:])
		case t.kind == str && !t.dynamic:
			out.WriteString(t.text)
		case t.path != "":
			v, ok := m.constantText(t.path, k, depth)
			out.WriteString(v)
			if !ok {
				return out.String(), false
			}
			s.from += t.end - k - 1 // the name counts as one
			k = t.end - 1
		default:
			return "", false
		}
	}
	return out.String(), true
}

// inserts are the names in a string of Kotlin.
var inserts = regexp.MustCompile(`\$\{[^}]*\}|\$\w+`)

// constantText returns the value of a constant used at i.
func (m *matcher) constantText(name string, i, depth int) (string, bool) {
	for _, full := range m.resolve(name) {
		p := strings.Split(full, ".")
		if v, ok := m.rules.Texts[strings.Join(p[max(0, len(p)-2):], ".")]; ok {
			return v, true
		}
	}
	short := name[strings.LastIndexByte(name, '.')+1:]
	if m.given == nil {
		m.given = map[string][]int{}
		for k := range m.tokens {
			if n := k - 1; m.is(k, "=") && m.at(n).kind == ident {
				if m.is(n-1, ":") && m.at(n-2).kind == ident { // the type, in Kotlin
					n -= 2
				}
				m.given[m.tokens[n].text] = append(m.given[m.tokens[n].text], k)
			}
		}
	}
	at := m.given[short]
	if len(at) == 0 {
		if v := m.constantOf(name); len(v) == 1 {
			return v[0].text, true
		}
	}
	if len(at) != 1 || at[0] < i && i < at[0]+3 {
		return "", false
	}
	if in := m.around(at[0]); in >= 0 && in != m.around(i) {
		return "", false // of another function
	}
	if in := m.around(i); in >= 0 && short == name && m.parameter(m.regions[in].params, name) {
		return "", false
	}
	end := at[0] + 1
	for ; end < len(m.tokens); end++ {
		if m.is(end, ";") || m.is(end, ",") || m.is(end, ")") || m.is(end, "}") {
			break
		}
		if end > at[0]+1 && m.at(end).line > m.at(end-1).line && !m.is(end, "+") && !m.is(end-1, "+") && !m.is(end, ".") {
			break
		}
	}
	return m.text(span{at[0] + 1, end}, depth+1)
}
