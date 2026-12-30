package sourcecode

import (
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
)

// file is the code of a file with what its names mean.
type file struct {
	tokens []token
	// aliases are the names given by the imports, with the full name.
	aliases map[string]string
	// origins are where the names of the other files of the project come from, in JavaScript and
	// Python; passed are the files whose names are also of this one.
	origins map[string]origin
	passed  []string
	// all are the modules imported with *.
	all []string
	// constants are the strings and the numbers given to a name, by its last part.
	constants map[string][]constant
	regions   []region
	language  string
	inner     []int  // the innermost function of each token
	pairs     []int  // the index after the bracket that closes each one
	skip      []bool // tokens of the imports
	// globals are the names that mean a library without an import.
	globals map[string]string
	// strict is set if a name means a library only after an import.
	strict bool
}

func parse(src, language string) *file {
	s, ok := syntaxes[language]
	f := &file{language: language, aliases: map[string]string{}, origins: map[string]origin{}, constants: map[string][]constant{}, strict: language == srclang.Python || language == srclang.JavaScript || language == srclang.Go || language == srclang.Swift || language == srclang.Dart}
	if !ok {
		return f
	}
	f.tokens = lex(src, s)
	f.pair()
	f.skip = make([]bool, len(f.tokens))
	for i := 0; i < len(f.tokens); i++ {
		end := i
		switch language {
		case srclang.Python:
			end = f.python(i)
		case srclang.JavaScript:
			end = f.javascript(i)
			if t := f.at(i); strings.HasSuffix(t.path, "crypto.subtle") && f.at(t.end).kind != ident && !f.is(t.end, "(") {
				for k := i - 1; k > i-20 && k > 0 && !f.is(k, ";") && !f.is(k, "{") && !f.is(k, "("); k-- {
					if f.is(k, "=") && f.at(k-1).kind == ident { // const c = x && x.crypto.subtle
						f.aliases[f.at(k-1).text] = webCrypto
						break
					}
				}
			}
		case srclang.Go:
			end = f.golang(i)
		case srclang.Rust, srclang.PHP:
			end = f.use(i)
			if f.language == srclang.Rust && f.is(i, "mod") && f.at(i+1).kind == ident { // a module of the project, not a crate
				if name := f.at(i + 1).text; f.aliases[name] == "" {
					f.aliases[name] = "self." + name
				}
			}
			if f.is(i, "cfg") && f.is(i+2, "test") { // #[cfg(test)] mod tests { }
				for end = i + 3; end < i+12 && !f.is(end, "{") && !f.is(end, ";"); end++ {
				}
				if f.is(end, "{") {
					end = f.closing(end)
				}
			}
		case srclang.Java, srclang.Kotlin:
			end = f.jvm(i)
			if f.is(i, "package") {
				end = f.line(i)
			}
		case srclang.CSharp:
			if f.is(i, "using") && !f.is(i+1, "(") && !f.is(i+1, "var") || f.is(i, "namespace") {
				end = f.line(i)
			}
		case srclang.Swift:
			end = f.swift(i)
		case srclang.Dart:
			end = f.dart(i)
		case srclang.Elixir:
			end = f.elixir(i)
		case srclang.C:
			// #if defined(TLS1_3_VERSION) asks what the library has.
			if f.is(i, "#") && slices.Contains([]string{"if", "ifdef", "ifndef", "elif", "undef", "error", "warning", "pragma"}, f.at(i+1).text) {
				for end = f.line(i); f.is(end-1, "\\") && end < len(f.tokens); {
					end = f.line(end)
				}
			}
		}
		if end > i {
			for k := i; k < min(end, len(f.skip)); k++ {
				f.skip[k] = true
			}
			i = end - 1
		}
	}
	f.functions(language)
	f.assignments()
	return f
}

func (f *file) at(i int) token {
	if i < 0 || i >= len(f.tokens) {
		return token{kind: punct}
	}
	return f.tokens[i]
}

func (f *file) is(i int, text string) bool {
	t := f.at(i)
	return t.kind != str && t.text == text
}

// line returns the index after the last token on the line of i.
func (f *file) line(i int) int {
	l := f.at(i).line
	for ; i < len(f.tokens) && f.tokens[i].line == l; i++ {
	}
	return i
}

// python reads "import a.b as c" and "from a.b import (c as d, e)".
func (f *file) python(i int) int {
	first := i == 0 || f.at(i-1).line != f.at(i).line || f.is(i-1, ";") || f.is(i-1, ":")
	switch {
	case first && f.is(i, "import") && f.at(i+1).path != "":
		end := f.line(i)
		for k := i + 1; k < end; {
			t := f.at(k)
			if t.path == "" {
				k++
				continue
			}
			k = t.end
			if f.is(k, "as") {
				f.aliases[f.at(k+1).text] = t.path
				f.origins[f.at(k+1).text] = origin{module: t.path}
				k += 2
			} else {
				root, _, _ := strings.Cut(t.path, ".")
				f.aliases[root] = root
				f.origins[root] = origin{module: root}
			}
		}
		return end
	case first && f.is(i, "from"):
		mod := f.at(i + 1)
		k, from := mod.end, mod.path
		if mod.path == "" || strings.HasPrefix(mod.path, ".") || !f.is(k, "import") {
			for k = i; k < len(f.tokens) && !f.is(k, "import") && f.at(k).line == f.at(i).line; k++ {
			}
			if !f.is(k, "import") {
				return i
			}
			mod.path, from = ".", "" // of the project itself
			for n := i + 1; n < k; n++ {
				from += f.at(n).text
			}
		}
		k++
		end := f.line(k - 1)
		if f.is(k, "(") {
			end = f.closing(k)
		}
		for ; k < end; k++ {
			switch t := f.at(k); {
			case t.kind == punct && t.text == "*":
				f.all = append(f.all, mod.path)
				f.passed = append(f.passed, from)
			case t.kind == ident && f.is(k+1, "as"):
				f.aliases[f.at(k+2).text] = mod.path + "." + t.text
				f.origins[f.at(k+2).text] = origin{from, t.text}
				k += 2
			case t.kind == ident:
				f.aliases[t.text] = mod.path + "." + t.text
				f.origins[t.text] = origin{from, t.text}
			}
		}
		return end
	}
	return i
}

// module is the name of a module of JavaScript without what does not identify it.
func module(name string) string {
	if strings.HasPrefix(name, ".") { // a file of the project
		for _, ext := range []string{".js", ".mjs", ".cjs"} {
			name = strings.TrimSuffix(name, ext)
		}
		return name
	}
	for _, scheme := range []string{"node:", "npm:", "jsr:"} {
		name = strings.TrimPrefix(name, scheme)
	}
	name = strings.TrimPrefix(name, "https://esm.sh/")
	if i := strings.LastIndexByte(name, '@'); i > 0 { // the version
		_, rest, _ := strings.Cut(name[i:], "/")
		name = strings.TrimSuffix(name[:i]+"/"+rest, "/")
	}
	for _, ext := range []string{".js", ".mjs", ".cjs"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}

// javascript reads the imports, and the calls to require given to a name.
func (f *file) javascript(i int) int {
	switch {
	case f.is(i, "export") && (f.is(i+1, "*") || f.is(i+1, "{")): // of another file: export * from "./a"
		k := i + 2
		if f.is(i+1, "{") {
			k = f.closing(i + 1)
		}
		if f.is(k, "from") && f.at(k+1).kind == str {
			mod := module(f.at(k + 1).text)
			if f.is(i+1, "*") {
				f.passed = append(f.passed, mod)
				return k + 2
			}
			for n := i + 2; n < k-1; n++ {
				if t := f.at(n); t.kind == ident {
					if f.is(n+1, "as") {
						n += 2
					}
					f.origins[f.at(n).text] = origin{mod, t.text}
				}
			}
			return k + 2
		}
	case f.is(i, "import") && !f.is(i+1, "("):
		end := i + 1
		for ; end < len(f.tokens) && f.tokens[end].kind != str; end++ {
			if f.is(end, ";") || end > i+400 {
				return i
			}
		}
		mod := module(f.at(end).text)
		for k := i + 1; k < end; k++ {
			switch t := f.at(k); {
			case f.is(k, "{"):
				last := f.closing(k)
				f.members(k+1, last-1, mod, "as")
				k = last - 1
			case f.is(k, "*") && f.is(k+1, "as"):
				f.aliases[f.at(k+2).text] = mod
				f.origins[f.at(k+2).text] = origin{module: mod}
				k += 2
			case t.kind == ident && t.text != "from" && t.text != "type":
				f.aliases[t.text] = mod // the default export is the module
				f.origins[t.text] = origin{module: mod}
			}
		}
		return end + 1
	case (f.is(i, "require") || f.is(i, "import")) && f.is(i+1, "(") && f.at(i+2).kind == str:
		mod := module(f.at(i + 2).text)
		k := i - 1
		if f.is(k, "await") {
			k--
		}
		if f.is(k, "(") && f.at(k-1).kind == ident { // __importDefault(require("crypto")) of the compilers
			for k--; f.at(k).kind == ident || f.is(k, "."); k-- {
			}
		}
		if !f.is(k, "=") {
			return i
		}
		from := origin{module: mod}
		if f.is(i+3, ")") && f.is(i+4, ".") && f.at(i+5).kind == ident { // require("crypto").webcrypto
			from.member = f.at(i + 5).text
			mod += "." + strings.TrimPrefix(f.at(i+5).path, ".")
		}
		if k--; !f.is(k, "}") {
			f.aliases[f.at(k).text] = mod
			f.origins[f.at(k).text] = from
			return i
		}
		start := k
		for depth := 0; start >= 0; start-- {
			if f.is(start, "}") {
				depth++
			} else if f.is(start, "{") {
				if depth--; depth == 0 {
					break
				}
			}
		}
		f.members(start+1, k, mod, ":")
		for ; start >= 0 && start <= k; start++ {
			f.skip[start] = true
		}
	}
	return i
}

// members reads "a, b as c" or "a, b: c".
func (f *file) members(from, to int, mod, as string) {
	for k := from; k < to; k++ {
		t := f.at(k)
		if t.kind != ident || t.text == "type" && f.at(k+1).kind == ident {
			continue
		}
		name := t.text
		if f.is(k+1, as) && f.at(k+2).kind == ident {
			name = f.at(k + 2).text
			k += 2
		}
		f.aliases[name] = mod + "." + t.text
		f.origins[name] = origin{mod, t.text}
		if f.is(k+1, "=") { // a default
			k += 2
		}
	}
}

// golang reads the imports: most often the name of a package is the
// last part of its path.
func (f *file) golang(i int) int {
	if !f.is(i, "import") {
		return i
	}
	end := f.line(i)
	if f.is(i+1, "(") {
		end = f.closing(i + 1)
	}
	for k := i + 1; k < end; k++ {
		t := f.at(k)
		if t.kind != str {
			continue
		}
		name := kb.GoName(t.text)
		if p := f.at(k - 1); p.kind == ident && p.text != "import" {
			name = p.text
		}
		f.aliases[name] = t.text
	}
	return end
}

// use reads the declarations of Rust and PHP, with groups: use a::{b, c::{d as e}, *};
func (f *file) use(i int) int {
	if !f.is(i, "use") || f.is(i+1, "(") {
		return i
	}
	end := i
	for ; end < len(f.tokens) && !f.is(end, ";"); end++ {
		if f.tokens[end].kind == str || end > i+400 {
			return i
		}
	}
	f.tree(i+1, end, "")
	return end
}

func (f *file) tree(from, to int, prefix string) {
	for k := from; k < to; k++ {
		t := f.at(k)
		switch {
		case f.is(k, "*"):
			f.all = append(f.all, strings.TrimSuffix(prefix, "."))
		case t.path != "":
			name := prefix + t.path
			short := name[strings.LastIndexByte(name, '.')+1:]
			k = t.end
			switch {
			case (f.is(k, "::") || f.is(k, "\\")) && f.is(k+1, "{"):
				last := min(f.closing(k+1), to)
				f.tree(k+2, last-1, name+".")
				k = last - 1
				continue
			case f.is(k, "::") && f.is(k+1, "*"):
				f.all = append(f.all, name)
				k++
				continue
			case f.is(k, "as"):
				short = f.at(k + 1).text
				k += 2
			case short == "self":
				name = strings.TrimSuffix(name, ".self")
				short = name[strings.LastIndexByte(name, '.')+1:]
			}
			f.aliases[short] = name
			k--
		}
	}
}

// swift reads "import CryptoKit" and "import struct CryptoKit.SHA256". The names of a module are
// used as they are.
func (f *file) swift(i int) int {
	if !f.is(i, "import") || f.is(i-1, ".") {
		return i
	}
	k := i + 1
	if slices.Contains([]string{"struct", "class", "enum", "protocol", "typealias", "func", "let", "var"}, f.at(k).text) && f.at(k+1).kind == ident {
		k++
	}
	t := f.at(k)
	if t.path == "" || t.line != f.at(i).line {
		return i
	}
	mod, _, _ := strings.Cut(t.path, ".")
	f.aliases[mod] = mod
	if !slices.Contains(f.all, mod) {
		f.all = append(f.all, mod)
	}
	return t.end
}

// dart reads "import 'package:crypto/crypto.dart' as c show sha256;".
func (f *file) dart(i int) int {
	if !f.is(i, "import") || f.at(i+1).kind != str {
		return i
	}
	end := i
	for ; end < min(i+400, len(f.tokens)) && !f.is(end, ";"); end++ {
	}
	mod, ok := strings.CutPrefix(f.at(i+1).text, "package:")
	if mod, _, _ = strings.Cut(mod, "/"); !ok && !strings.HasPrefix(mod, "dart:") {
		return end // of the project itself
	}
	for k := i + 2; k < end; k++ {
		if f.is(k, "as") && f.at(k+1).kind == ident {
			f.aliases[f.at(k+1).text] = mod
			return end
		}
	}
	for k := i + 2; k < end; k++ {
		if f.is(k, "show") {
			for k++; k < end && !f.is(k, "hide"); k++ {
				if t := f.at(k); t.kind == ident {
					f.aliases[t.text] = mod + "." + t.text
				}
			}
			return end
		}
	}
	if !slices.Contains(f.all, mod) {
		f.all = append(f.all, mod)
	}
	return end
}

// elixir reads "alias A.B, as: C", "alias A.{B, C}" and "import A". The full name of a module
// needs no declaration.
func (f *file) elixir(i int) int {
	t := f.at(i + 1)
	if !f.is(i, "alias") && !f.is(i, "import") || !f.first(i) || t.path == "" || t.line != f.at(i).line {
		return i
	}
	if f.is(i, "import") {
		f.all = append(f.all, t.path)
		return t.end
	}
	k := t.end
	if f.is(k, ".") && f.is(k+1, "{") {
		end := f.closing(k + 1)
		for k += 2; k < end; k++ {
			if n := f.at(k); n.path != "" {
				name := strings.TrimPrefix(n.path, ".")
				f.aliases[name[strings.LastIndexByte(name, '.')+1:]] = t.path + "." + name
				k = n.end
			}
		}
		return end
	}
	short := t.path[strings.LastIndexByte(t.path, '.')+1:]
	if f.is(k, ",") && f.is(k+1, "as") && f.is(k+2, ":") && f.at(k+3).kind == ident {
		short, k = f.at(k+3).text, k+4
	}
	if short != t.path {
		f.aliases[short] = t.path
	}
	return k
}

// member returns the text of a name of a list of choices, given where only one of them can be:
// .sha256 of Swift, HashAlgorithm.sha256, JWTAlgorithm.HS256. The index after it is the second
// result.
func (f *file) member(i int) (token, int, bool) {
	if f.language != srclang.Swift && f.language != srclang.Dart {
		return token{}, 0, false
	}
	t := f.at(i)
	if f.is(i, ".") && f.language == srclang.Swift && f.at(i+1).path != "" {
		if p := f.at(i - 1); p.kind != punct && !slices.Contains(beforeChoice, p.text) || p.text == ")" || p.text == "]" || p.text == "}" {
			return token{}, 0, false
		}
		t = f.at(i + 1)
	} else if t.path == "" || t.path[0] < 'A' || t.path[0] > 'Z' || !strings.Contains(t.path, ".") {
		return token{}, 0, false // a value of the project: self.algorithm
	}
	return token{kind: str, text: t.path[strings.LastIndexByte(t.path, '.')+1:], line: t.line}, t.end, true
}

// nested returns the choice inside another, that says more: .sha2(.sha256). In .sha3(.sha256) both
// are needed.
func (f *file) nested(outer token, i int) (token, bool) {
	if !f.is(i, "(") {
		return outer, false
	}
	v, _, ok := f.member(i + 1)
	if !ok {
		return outer, false
	}
	if n, ok := strings.CutPrefix(v.text, "sha"); ok && outer.text == "sha3" {
		v.text = "sha3-" + n
	}
	return v, true
}

// assignments finds the constants: name = "value", name: "value", and the default values of
// the parameters. Of a choice all the values are taken.
func (f *file) assignments() {
	for i := 1; i < len(f.tokens); i++ {
		if t := f.at(i); f.language == srclang.Elixir && t.field && f.first(i) && f.at(i+1).line == t.line { // @algorithm :sha256
			if v := f.values(i + 1); len(v) > 0 && !f.is(i+1, "=") {
				f.constants[t.text] = append(f.constants[t.text], constant{i, v, true})
			}
			continue
		}
		if !f.is(i, "=") && !f.is(i, ":=") && !f.is(i, ":") || f.at(i-1).kind != ident && f.at(i-1).kind != str {
			continue
		}
		if f.is(i, ":") && f.language == srclang.Python && f.at(i+1).line != f.at(i).line {
			continue // the first line of a class, not a type
		}
		at := i - 1
		name := f.at(at).text
		member := f.field(at)
		if f.is(i, ":") && f.at(i+1).kind != str && f.at(i+1).kind != number {
			// a type: "name: str = value", "const NAME: &str = value"
			k := i + 1
			for ; k < i+6 && (f.at(k).kind == ident || f.is(k, "&") || f.language == srclang.Swift && f.is(k, ".") || f.is(k, "[") || f.is(k, "]")); k++ {
			}
			if !f.is(k, "=") {
				continue
			}
			i = k
		}
		if v := f.values(i + 1); len(v) > 0 {
			f.constants[name] = append(f.constants[name], constant{at, v, member})
		}
	}
}

// values returns the strings and numbers that an expression can be, without those given to
// the functions that it calls.
func (f *file) values(i int) []token {
	var out []token
	line := f.at(i).line
	if k := f.elements(i); k > 0 {
		return f.list(k)
	}
	if f.is(i, "[") || f.is(i, "(") || f.is(i, "{") && f.language == srclang.Elixir {
		return f.list(i)
	}
	for end := i + 60; i < min(end, len(f.tokens)); i++ {
		t := f.tokens[i]
		if v, next, ok := f.member(i); ok && (t.line == line || f.is(i, ".")) {
			if v, ok := f.nested(v, next); ok || !f.is(next, "(") {
				out = append(out, v)
			}
			i, line = next-1, t.line
			continue
		}
		switch {
		case t.kind == str || t.kind == number:
			if f.is(i+1, "+") || f.is(i-1, "+") {
				t.dynamic = true
			}
			out = append(out, t)
		case t.kind == punct && strings.Contains("([{", t.text):
			i = f.closing(i) - 1
		case t.kind == punct && strings.Contains(";,)]}", t.text):
			return out
		case t.line > line+1 && !f.is(i, "?") && !f.is(i, ":") && !f.is(i, "||"):
			return out
		case t.line > line && t.kind == ident:
			return out
		}
		line = t.line
	}
	return out
}

// list returns the strings and numbers in the brackets at i.
func (f *file) list(i int) []token {
	var out []token
	for k := i + 1; k < min(f.closing(i), i+200); k++ {
		if t := f.tokens[k]; t.kind == str || t.kind == number {
			out = append(out, t)
		}
	}
	return out
}

// elements returns the bracket of the elements of a list that begins at i: []string{"a"} of Go,
// new String[]{"a"}, List.of("a"), arrayOf("a"); 0 if it is something else.
func (f *file) elements(i int) int {
	if f.is(i, "new") && f.is(i+2, "[") && f.is(i+3, "]") && f.is(i+4, "{") {
		return i + 4
	}
	if t := f.at(i); f.is(t.end, "(") && slices.Contains([]string{"List.of", "Set.of", "Arrays.asList", "arrayOf", "listOf", "setOf"}, t.path) {
		return t.end
	}
	if f.is(i, "[") && f.is(i+1, "]") && f.at(i+2).path != "" && f.is(f.at(i+2).end, "{") {
		return f.at(i + 2).end
	}
	return 0
}

// resolve returns the full names of a dotted name.
func (f *file) resolve(name string) []string {
	if strings.HasPrefix(name, ".") {
		return nil
	}
	first, rest, more := strings.Cut(name, ".")
	if full, ok := f.aliases[first]; ok {
		if rest = strings.TrimPrefix(rest, "default."); more {
			full += "." + rest
		}
		if f.language == srclang.Swift && full == name { // a type can have the name of its module
			out := []string{full}
			for _, m := range f.all {
				out = append(out, m+"."+name)
			}
			return out
		}
		return []string{full}
	}
	if full, ok := f.globals[first]; ok {
		return []string{strings.TrimSuffix(full+"."+rest, ".")}
	}
	var out []string
	if !f.strict && (more || len(f.all) == 0) {
		out = []string{name}
	}
	for _, m := range f.all {
		out = append(out, m+"."+name)
	}
	return out
}
