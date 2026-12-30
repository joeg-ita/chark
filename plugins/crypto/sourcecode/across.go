package sourcecode

import (
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
)

// The name of an algorithm often crosses a file: a constant of another one, HashType.SHA256, or
// the argument of a function that gives it to a library, digest("sha256", data). Only what the
// imports say is followed, never a name that is only the same.

// origin is where an imported name of JavaScript and Python comes from: a member of a module, or
// the module if the member is empty.
type origin struct{ module, member string }

// taken is a function that gives one of its parameters to a library.
type taken struct {
	owner  string
	params []string
	index  int
	api    string // the function of the library
	as     string // the kind of what is named
	line   int
}

// shared is a constant that other files can see.
type shared struct {
	owner  string // the class, the enumeration or the object that has it
	values []token
	line   int
}

// summary is what is kept of a file that another one refers to.
type summary struct {
	path     string
	language string
	// names has the imports, without the code.
	names  *file
	consts map[string][]shared
	takes  map[string][]taken
}

// project has the files that others refer to. A plugin is made for one scan, so it can keep
// them until the end.
type project struct {
	mu    sync.Mutex
	files map[string]func() *summary            // by location
	trees map[string]func() map[string][]string // the files with a class of a tree, by its location
}

// scope is a file in its project.
type scope struct {
	*project
	tree   fs.FS
	prefix string // the location of the tree
	path   string
	options
}

// read returns a file of the tree, or nil. Each one is read once.
func (s *scope) read(p string) *summary {
	key := s.prefix + p
	s.mu.Lock()
	get := s.files[key]
	if get == nil {
		at := *s
		get = sync.OnceValue(func() *summary { return at.load(p) })
		s.files[key] = get
	}
	s.mu.Unlock()
	return get()
}

func (s *scope) load(p string) *summary {
	language, syntax := languages(p)
	if catalog[language] == nil || !s.Dependencies && srclang.Dependency(p) || kb.JavaLibrary(p) {
		return nil
	}
	if st, err := fs.Lstat(s.tree, p); err != nil || !st.Mode().IsRegular() || st.Size() > s.MaxSize {
		return nil
	}
	in, err := s.tree.Open(p)
	if err != nil {
		return nil // the file itself is reported, if it cannot be read
	}
	defer in.Close()
	b, err := io.ReadAll(io.LimitReader(in, s.MaxSize+1))
	if err != nil || int64(len(b)) > s.MaxSize {
		return nil
	}
	m := newMatcher(decode(b), syntax, language)
	m.run()
	o := &summary{path: p, language: syntax, consts: map[string][]shared{}, takes: m.takes}
	o.names = &file{language: syntax, aliases: m.aliases, origins: m.origins, passed: m.passed}
	owners := m.owners()
	for name, cs := range m.constants {
		for _, c := range cs {
			if m.around(c.at) < 0 {
				o.consts[name] = append(o.consts[name], shared{owners[c.at], c.values, m.at(c.at).line})
			}
		}
	}
	for name, ts := range m.takes {
		for i := range ts {
			ts[i].owner = owners[m.takesAt[name][i]]
		}
	}
	return o
}

// languages returns the language of the rules of a file, and that of its syntax.
func languages(p string) (language, syntax string) {
	language = srclang.Of(p)
	switch syntax = language; language {
	case srclang.TypeScript:
		syntax = srclang.JavaScript
	case srclang.Scala:
		syntax = srclang.Kotlin
	}
	if l := sameAs[language]; l != "" {
		language = l
	}
	return language, syntax
}

// extensions are those that an import of JavaScript leaves out, or writes as .js.
var extensions = []string{".ts", ".tsx", ".mts", ".js", ".mjs", ".cjs", ".jsx", "/index.ts", "/index.js", "/index.mjs", ""}

// target returns the file that a name of this one comes from, and the names inside of it.
func (s *scope) target(f *file, name string) (*summary, []string) {
	parts := strings.Split(name, ".")
	switch f.language {
	case srclang.JavaScript:
		from, ok := f.origins[parts[0]]
		if !ok || !strings.HasPrefix(from.module, ".") {
			return nil, nil
		}
		if from.member != "" {
			parts[0] = from.member
		} else {
			parts = parts[1:]
		}
		base := path.Join(path.Dir(s.path), from.module)
		for _, ext := range extensions {
			if o := s.read(base + ext); o != nil {
				return o, parts
			}
		}
	case srclang.Python:
		return s.python(f, parts)
	case srclang.Java, srclang.Kotlin, srclang.PHP:
		return s.class(f, parts)
	}
	return nil, nil
}

// python finds a module: next to the file for "from .a import b", or in one of the directories
// around it, that can be the first of the import path.
func (s *scope) python(f *file, parts []string) (*summary, []string) {
	from, ok := f.origins[parts[0]]
	if !ok {
		return nil, nil
	}
	parts = parts[1:]
	if from.member != "" {
		parts = append([]string{from.member}, parts...)
	}
	mod := strings.TrimLeft(from.module, ".")
	dir := path.Dir(s.path)
	up := len(from.module) - len(mod)
	for range up - 1 {
		dir = path.Dir(dir)
	}
	names := parts
	if mod != "" {
		names = append(strings.Split(mod, "."), parts...)
	}
	for {
		for n := len(names); n > 0; n-- {
			at := path.Join(append([]string{dir}, names[:n]...)...)
			for _, p := range []string{at + ".py", at + "/__init__.py"} {
				if p == s.path {
					continue
				}
				if o := s.read(p); o != nil {
					return o, names[n:]
				}
			}
		}
		if up > 0 { // the names of the package itself
			if o := s.read(path.Join(dir, "__init__.py")); o != nil && path.Join(dir, "__init__.py") != s.path {
				return o, names
			}
			return nil, nil
		}
		if dir == "." || dir == "/" {
			return nil, nil
		}
		dir = path.Dir(dir)
	}
}

// class finds the file of a class of Java, Kotlin and PHP, that has its name.
func (s *scope) class(f *file, parts []string) (*summary, []string) {
	full, ok := f.aliases[parts[0]]
	if !ok {
		if parts[0] == "" || parts[0][0] < 'A' || parts[0][0] > 'Z' {
			return nil, nil
		}
		for _, ext := range classFiles[f.language] { // one of the same package needs no import
			if p := path.Join(path.Dir(s.path), parts[0]+ext); p != s.path {
				if o := s.read(p); o != nil {
					return o, parts[1:]
				}
			}
		}
		return nil, nil
	}
	names := append(strings.Split(strings.TrimPrefix(full, "."), "."), parts[1:]...)
	at := slices.IndexFunc(names, func(n string) bool { return n != "" && n[0] >= 'A' && n[0] <= 'Z' })
	if f.language == srclang.PHP {
		at = len(names) - len(parts) // the parts of the namespace have capital letters too
	}
	if at < 1 {
		return nil, nil
	}
	best, found := 0, ""
	for _, p := range s.index()[names[at]] {
		if !slices.Contains(classFiles[f.language], path.Ext(p)) {
			continue
		}
		dirs, same := strings.Split(path.Dir(p), "/"), 0
		for same < min(at, len(dirs)) && strings.EqualFold(dirs[len(dirs)-1-same], names[at-1-same]) {
			same++
		}
		switch {
		case f.language != srclang.PHP && same < at || same == 0 || same < best:
		case same == best:
			found = "" // two files for the same name
		default:
			best, found = same, p
		}
	}
	if found == "" || found == s.path {
		return nil, nil
	}
	return s.read(found), names[at+1:]
}

// classFiles are the files that have the name of their class.
var classFiles = map[string][]string{srclang.Java: {".java", ".kt"}, srclang.Kotlin: {".kt", ".java"}, srclang.PHP: {".php"}}

// maxIndex is how many files of a tree are listed: the others are not found.
const maxIndex = 500_000

// index returns the files with a class by their name, without the extension.
func (s *scope) index() map[string][]string {
	s.mu.Lock()
	get := s.trees[s.prefix]
	if get == nil {
		tree := s.tree
		get = sync.OnceValue(func() map[string][]string {
			out, n := map[string][]string{}, 0
			_ = fs.WalkDir(tree, ".", func(p string, e fs.DirEntry, err error) error {
				if err != nil {
					return nil // what cannot be read is not found
				}
				if n++; n > maxIndex {
					return fs.SkipAll
				}
				if e.IsDir() {
					if e.Name() == ".git" || srclang.Dependency(p+"/x") {
						return fs.SkipDir
					}
					return nil
				}
				if ext := path.Ext(p); (ext == ".java" || ext == ".kt" || ext == ".php") && !srclang.Test(p) {
					name := strings.TrimSuffix(path.Base(p), ext)
					out[name] = append(out[name], p)
				}
				return nil
			})
			return out
		})
		s.trees[s.prefix] = get
	}
	s.mu.Unlock()
	return get()
}

// maxHops is how many files can only pass a name on: export * from "./types".
const maxHops = 4

// follow calls do with the file that a name comes from, and with those that this one takes it
// from, until one knows it.
func (s *scope) follow(f *file, name string, do func(o *summary, names []string) bool) {
	at := *s
	for range maxHops {
		o, names := at.target(f, name)
		if o == nil || len(names) == 0 || do(o, names) {
			return
		}
		f, at.path = o.names, o.path
		if _, ok := f.origins[names[0]]; !ok {
			for _, mod := range f.passed {
				one := &file{language: f.language, origins: map[string]origin{names[0]: {mod, names[0]}}}
				if o, names := at.target(one, strings.Join(names, ".")); o != nil && len(names) > 0 && do(o, names) {
					return
				}
			}
			return
		}
		name = strings.Join(names, ".")
	}
}

// owner returns the name of what has the last of the names in this file.
func (o *summary) owner(names []string) string {
	if len(names) > 1 {
		return names[len(names)-2]
	}
	if classFiles[o.language] != nil {
		return strings.TrimSuffix(path.Base(o.path), path.Ext(o.path))
	}
	return ""
}

// constantOf returns the values of a constant of another file. If it is given a value more than
// once, or one that is not only a text, it has none.
func (m *matcher) constantOf(name string) []token {
	first, _, _ := strings.Cut(name, ".")
	if m.scope == nil || first == "" || !m.foreignName(first) {
		return nil
	}
	var out []token
	m.scope.follow(m.file, name, func(o *summary, names []string) bool {
		if len(names) > 1 && names[len(names)-1] == "value" { // of an enumeration of Python and PHP
			names = names[:len(names)-1]
		}
		n := 0
		for _, c := range o.consts[names[len(names)-1]] {
			if c.owner == o.owner(names) {
				n++
				out = c.values
			}
		}
		if n != 1 || slices.ContainsFunc(out, func(t token) bool { return t.dynamic || t.kind != str }) {
			out = nil
		}
		return n > 0
	})
	return out
}

// ownerWords are before the name of what has members.
var ownerWords = []string{"class", "enum", "interface", "object", "struct", "trait", "namespace"}

// unnamed is the owner of what is inside something without a name, as the body of a function.
const unnamed = "?"

// owners returns, for each token, the name of the class, of the enumeration or of the object
// that has it; it is empty for what is of the file.
func (f *file) owners() []string {
	out := make([]string, len(f.tokens))
	if f.language == srclang.Python {
		type block struct {
			column int
			name   string
		}
		var open []block
		for i, t := range f.tokens {
			if i == 0 || f.tokens[i-1].line != t.line {
				for len(open) > 0 && t.column <= open[len(open)-1].column {
					open = open[:len(open)-1]
				}
			}
			if len(open) > 0 {
				out[i] = open[len(open)-1].name
			}
			if f.first(i) && t.kind == ident {
				switch {
				case t.text == "class":
					open = append(open, block{t.column, f.at(i + 1).text})
				case t.text == "def":
					open = append(open, block{t.column, unnamed})
				}
			}
		}
		return out
	}
	open := []string{""}
	for i, t := range f.tokens {
		if t.kind == punct && t.text == "}" && len(open) > 1 {
			open = open[:len(open)-1]
		}
		out[i] = open[len(open)-1]
		if t.kind == punct && t.text == "{" {
			open = append(open, f.opened(i, out[i]))
		}
	}
	return out
}

// opened returns the name of what the bracket at i begins, inside of another.
func (f *file) opened(i int, outer string) string {
	if f.is(i-1, "object") && f.is(i-2, "companion") { // its members are of the class
		return outer
	}
	for k := i - 1; k >= 0 && k > i-40 && !f.is(k, ";") && !f.is(k, "}") && !f.is(k, "{"); k-- {
		t := f.at(k)
		if t.kind == ident && slices.Contains(ownerWords, t.text) && f.at(k+1).kind == ident && !slices.Contains(ownerWords, f.at(k+1).text) {
			return f.at(k + 1).text
		}
		if f.language == srclang.JavaScript && f.is(k, "=") {
			for n := k - 1; n > 0 && n > k-12; n-- { // const A: T = {
				if w := f.at(n - 1).text; f.at(n).kind == ident && (w == "const" || w == "let" || w == "var") {
					return f.at(n).text
				}
			}
			break
		}
	}
	return unnamed
}

// modifiers can be before the name of a parameter.
var modifiers = []string{"public", "private", "protected", "readonly", "override", "final", "vararg", "const", "val", "var", "crossinline", "noinline"}

// parameters returns the names of the parameters of a function, in order. One without a name, as
// those that divide an object, is empty.
func (f *file) parameters(s span) []string {
	typed := f.language == srclang.Java || f.language == srclang.CSharp || f.language == srclang.PHP || f.language == srclang.C || f.language == srclang.Dart
	if !f.is(s.from, "(") {
		return nil
	}
	var out []string
	for k := s.from + 1; k < s.to-1; {
		name, end := "", k
		for named := false; end < s.to-1 && !f.is(end, ","); end++ {
			switch t := f.at(end); {
			case t.kind == punct && strings.Contains("([{", t.text):
				end = f.closing(end) - 1
			case f.is(end, "<"): // the types of Java
				for depth := 1; depth > 0 && end+1 < s.to-1; {
					if end++; f.is(end, "<") {
						depth++
					} else if f.is(end, ">") {
						depth--
					}
				}
			case f.is(end, "=") || f.is(end, ":"):
				named = true
			case t.kind == ident && !named && !slices.Contains(modifiers, t.text) && (typed || name == ""):
				name = t.text
			}
		}
		out = append(out, name)
		k = end + 1
	}
	if f.language == srclang.Python && len(out) > 0 && (out[0] == "self" || out[0] == "cls") {
		out = out[1:]
	}
	return out
}

// function returns the name of the function of a region.
func (f *file) function(r region) string {
	if t := f.at(r.params.from - 1); t.kind == ident && !slices.Contains([]string{"function", "async", "fn", "func"}, t.text) {
		return t.text
	}
	k := r.params.from - 1
	for ; f.at(k).kind == ident; k-- { // const digest = async (name) => {
	}
	if f.is(k, "=") && f.at(k-1).kind == ident {
		return f.at(k - 1).text
	}
	return ""
}

// takesParameter notes that a function of this file gives a parameter to a library.
func (m *matcher) takesParameter(i int, api string, r rule) {
	s, ok := m.place(i, r)
	if !ok {
		return
	}
	t, in := m.tokens[s.from], m.around(s.from)
	if t.path != t.text || t.path == "" || t.end != s.to || in < 0 {
		return
	}
	at := m.regions[in]
	params := m.parameters(at.params)
	k, name := slices.Index(params, t.text), m.function(at)
	if k < 0 || name == "" {
		return
	}
	if m.takes == nil {
		m.takes, m.takesAt = map[string][]taken{}, map[string][]int{}
	}
	m.takes[name] = append(m.takes[name], taken{params: params, index: k, api: api, as: r.As, line: m.tokens[i].line})
	where := max(0, at.params.from-1)
	if m.language == srclang.Python {
		where = at.from // def: the name is already a part of the function
	}
	m.takesAt[name] = append(m.takesAt[name], where)
}

// place returns where the argument with the name is, if it is there.
func (m *matcher) place(i int, r rule) (span, bool) {
	args := m.arguments(i)
	for _, a := range args {
		if t := m.at(a.from); t.kind == ident && slices.Contains(r.Key, t.text) && (m.is(a.from+1, "=") || m.is(a.from+1, ":")) && a.from+2 < a.to {
			return span{a.from + 2, a.to}, true
		}
	}
	if r.Arg == nil || *r.Arg >= len(args) || *r.Arg < -len(args) {
		return span{}, false
	}
	s := args[(*r.Arg+len(args))%len(args)]
	return s, s.from < s.to
}

// imported returns the values of an argument that is only the name of a constant of another file.
func (m *matcher) imported(s span) []token {
	if s.from >= s.to || m.tokens[s.from].path == "" || m.tokens[s.from].end != s.to {
		return nil
	}
	return m.constantOf(m.tokens[s.from].path)
}

// itself are the names that an object has for itself.
var itself = []string{"this", "self", "static", "cls"}

// callers finds the calls, with the name of an algorithm, to the functions that give a parameter
// to a library: those of this file, and those of the files that it imports.
func (m *matcher) callers() {
	defined := map[int]bool{}
	for _, r := range m.regions {
		defined[r.params.from] = true
	}
	for i, t := range m.tokens {
		if t.path == "" || m.skip[i] || strings.HasPrefix(t.path, ".") || !m.is(t.end, "(") || defined[t.end] {
			continue
		}
		first, _, dotted := strings.Cut(t.path, ".")
		if fs := m.takes[t.path[strings.LastIndexByte(t.path, '.')+1:]]; fs != nil && (!dotted || slices.Contains(itself, first)) {
			m.give(i, fs, "")
			continue
		}
		if m.scope == nil || !m.foreignName(first) || !m.mayName(i) {
			continue
		}
		if _, _, ok := m.rule(i); ok {
			continue // a library
		}
		m.scope.follow(m.file, t.path, func(o *summary, names []string) bool {
			var fs []taken
			for _, f := range o.takes[names[len(names)-1]] {
				if f.owner == o.owner(names) {
					fs = append(fs, f)
				}
			}
			m.give(i, fs, m.scope.prefix+o.path)
			return fs != nil
		})
	}
}

// foreignName reports whether a name can be of another file of the project.
func (f *file) foreignName(first string) bool {
	switch f.language {
	case srclang.JavaScript:
		return strings.HasPrefix(f.origins[first].module, ".")
	case srclang.Python:
		return f.origins[first].module != ""
	case srclang.Java, srclang.Kotlin, srclang.PHP:
		return f.aliases[first] != "" || first[0] >= 'A' && first[0] <= 'Z'
	}
	return false
}

// mayName reports whether an argument of the call at i can be the name of an algorithm: most
// calls have none, and the file of their function is not read.
func (m *matcher) mayName(i int) bool {
	for _, a := range m.arguments(i) {
		for k := a.from; k < min(a.to, a.from+3); k++ {
			switch t := m.tokens[k]; {
			case t.kind == str && !t.dynamic && len(t.text) < 64 && likelyName.MatchString(t.text):
				return true
			case t.path != "" && t.end == a.to && (likely.MatchString(t.path) || likely.MatchString(m.tokens[i].path)):
				return true
			}
		}
	}
	return false
}

// likely are the names of what has to do with cryptography.
var likely = regexp.MustCompile(`(?i)hash|digest|crypt|cipher|sign|verif|mac|alg|sha\d|md5|aes|rsa|curve|kdf|jw`)

// likelyName is what the names of the algorithms begin with.
var likelyName = regexp.MustCompile(`(?i)^(?:sha|md\d|aes|a\d{3}|des|3des|rsa|dsa|ec|ed\d|eddsa|x\d|p-?\d|secp|prime|brainpool|hmac|hs\d|rs\d|es\d|ps\d|rc\d|chacha|blowfish|bf|cast|camellia|aria|sm\d|blake|ripemd|rmd|whirlpool|keccak|shake|pbkdf|hkdf|scrypt|bcrypt|argon|ml-|slh-)`)

// give reports the algorithms that the call at i gives to a function, that gives them to a
// library. If the function is of another file, where is its location.
func (m *matcher) give(i int, fs []taken, where string) {
	args, t := m.arguments(i), m.tokens[i]
	named := func(k int) bool {
		return m.at(k).kind == ident && (m.language == srclang.Python && m.is(k+1, "=") || m.language == srclang.PHP && m.is(k+1, ":"))
	}
	for _, f := range fs {
		if len(args) > len(f.params) || m.language == srclang.Java && m.syntax == srclang.Java && len(args) != len(f.params) {
			continue // another function with the same name
		}
		var s span
		if k := slices.IndexFunc(args, func(a span) bool { return named(a.from) && m.at(a.from).text == f.params[f.index] }); k >= 0 {
			s = span{args[k].from + 2, args[k].to}
		} else if f.index < len(args) && !named(args[f.index].from) {
			s = args[f.index]
		}
		vals := m.value(s)
		if len(vals) == 0 {
			vals = m.imported(s)
		}
		for _, v := range vals {
			if v.kind != str || v.dynamic {
				continue
			}
			for _, a := range algorithms(f.as, v, true) {
				m.used[token{text: v.text, line: v.line}] = true
				context := fmt.Sprintf("%s %s, given to %s", t.path, v.text, f.api)
				if where != "" {
					context += fmt.Sprintf(" in %s:%d", where, f.line)
				}
				m.add(a, t.line, context, f.api)
			}
		}
	}
}

// notCrypto are the names of the functions for hashes that are not for cryptography.
var notCrypto = regexp.MustCompile(`(?i)^(?:xxh(?:ash)?\d*|crc\w*|adler32|fnv\w*|joaat|murmur\w*)$`)
