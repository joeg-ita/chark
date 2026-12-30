// Package sourcecode finds the cryptography that source code asks of its libraries, in many
// languages. It reads the words of the code, not its meaning: it follows the names given by
// the imports and the constants of the same file, and nothing across files. The rules, one
// list for each language, are in rules.yaml.
package sourcecode

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	resyntax "regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/internal/kb"
	"github.com/joeg-ita/chark/internal/srclang"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "source-crypto"

const maxSize = 8 << 20

//go:embed rules.yaml
var rulesYAML []byte

// rule says what a name of a library means. In the file, a string is the algorithm.
type rule struct {
	Alg  string   // also more than one, with spaces between
	TLS  string   // a version of TLS
	Mode string   // of the cipher beside it
	Run  string   // the kind of what is chosen without its name, if there is no algorithm
	None bool     // nothing: it only looks like the others
	Of   []string // the file must have one of these texts, in lower case
	Join bool     // the arguments are the rest of the name of the cipher: AES.new(256, :CBC)
	// The algorithm is named by an argument: the position, or the names it can have. As is
	// one of the kinds of kb.API, or "java:" and a service of the Java API.
	As      string
	Arg     *int
	Key     []string
	Also    []string // other names that are read too: "alg" and "enc" of a token
	Default string   // if the argument is not there
	// Quiet is set if nothing is said when the name is not known: another library can have the
	// same function.
	Quiet bool
	// The size of the key, in the same way.
	Size    *int
	SizeKey []string `yaml:"size_key"`
	// Hash is where the hash function beside the algorithm is.
	Hash    *int
	HashKey []string `yaml:"hash_key"`
	// The curve.
	// Constants are the names that an argument can have, instead of a text.
	Constants map[string]string
	// Call is set for a short name that means something only in a call: SHA1 is also an enum.
	Call     bool
	Curve    *int
	CurveKey []string `yaml:"curve_key"`
	// found are the algorithms that are known already.
	found []kb.Algorithm
}

// text are the names of the algorithms, for a call that takes this one as an argument.
func (r rule) text() string {
	names := []string{r.Alg}
	for _, a := range r.found {
		names = append(names, a.Name)
	}
	return strings.Trim(strings.Join(names, " "), " ")
}

func (r *rule) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&r.Alg)
	}
	type plain rule
	return n.Decode((*plain)(r))
}

// pattern is a form of many names. It is compared with the last part of a name, or with the
// full name after the imports.
type pattern struct {
	Match string
	Full  bool
	As    string
	Name  string   // what As reads, with the groups of the expression; if missing, the first
	Of    []string // the file must have one of these texts, in lower case
	// Instead of As: the same as in a rule, with the groups of the expression in the names.
	Alg, TLS, Mode string
	Size           *int
	// Run is the kind of what the name chooses without saying it all: a mode without the cipher.
	Run  string
	Call bool
	// Generic is set for a class that is followed by its types: PasswordHasher<User>.
	Generic bool
	re      *regexp.Regexp
	prefix  string // what every name of this form begins with
}

// begins returns the fixed text that an expression begins with. Comparing it takes much less time
// than the expression, and almost no name has it.
func begins(expr string) string {
	re, err := resyntax.Parse(expr, resyntax.Perl)
	if err != nil {
		return ""
	}
	re = re.Simplify()
	if re.Op != resyntax.OpConcat || len(re.Sub) < 2 || re.Sub[0].Op != resyntax.OpBeginText || re.Sub[1].Op != resyntax.OpLiteral || re.Sub[1].Flags&resyntax.FoldCase != 0 {
		return ""
	}
	return string(re.Sub[1].Rune)
}

// expand returns the rule of a name for a pattern without As.
func (p *pattern) expand(name string, m []int) (rule, bool) {
	fill := func(s string) string { return string(p.re.ExpandString(nil, s, name, m)) }
	r := rule{TLS: fill(p.TLS), Mode: strings.ToUpper(strings.ReplaceAll(fill(p.Mode), "_", "-")), Size: p.Size, Run: p.Run}
	for _, n := range strings.Fields(fill(p.Alg)) {
		a, ok := kb.Find(strings.Trim(strings.ReplaceAll(n, "_", "-"), "-"))
		if !ok {
			return rule{}, false
		}
		r.found = append(r.found, a)
	}
	if r.TLS != "" {
		if _, ok := kb.TLS(r.TLS); !ok {
			return rule{}, false
		}
	}
	return r, true
}

// read returns the rule of a name.
func (p *pattern) read(name string, call bool) (rule, bool) {
	if !strings.HasPrefix(name, p.prefix) {
		return rule{}, false
	}
	m := p.re.FindStringSubmatchIndex(name)
	if m == nil || p.Call && !call {
		return rule{}, false
	}
	if p.As == "" {
		return p.expand(name, m)
	}
	text := p.Name
	if text == "" {
		text = "$1"
	}
	text = string(p.re.ExpandString(nil, text, name, m))
	if p.As == kb.APISodium {
		text = strings.ToLower(text) // cryptoSecretbox
	}
	if !slices.Contains([]string{kb.APISodium, kb.APIPKCS11, kb.APIConst}, p.As) {
		text = strings.ReplaceAll(text, "_", "-")
	}
	as := kb.Names(p.As, text)
	return rule{found: as}, as != nil
}

type rules struct {
	// Names are full names, after the imports.
	Names map[string]rule
	// Suffixes are parts of names that mean the same wherever they are.
	Suffixes map[string]rule
	Patterns []*pattern
	// Strings are the forms of the texts that name an algorithm wherever they are.
	Strings []*pattern
	// Texts are the values of the constants of the libraries, by class and name: they can be
	// parts of a name.
	Texts map[string]string
	// Modules are other names of a module, or of a part of it.
	Modules map[string]string
	// Globals are the names that the libraries give to the pages that load them.
	Globals map[string]string
	// Methods are called on a value whose type is not known: they count if the file has one of
	// the texts of MethodsOf, in lower case.
	Methods   map[string]rule
	MethodsOf map[string][]string `yaml:"methods_of"`
	// Types are the classes that mean something also where a variable is declared, if the
	// file has the text of TypesOf.
	Types   map[string]rule
	TypesOf string `yaml:"types_of"`
	// BouncyCastle is set if its classes can be there.
	BouncyCastle bool `yaml:"bouncy_castle"`
}

var catalog = func() map[string]*rules {
	out := map[string]*rules{}
	dec := yaml.NewDecoder(bytes.NewReader(rulesYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&out); err != nil {
		panic(fmt.Errorf("rules.yaml: %w", err)) // embedded: the tests load it too
	}
	all := out["*"]
	delete(out, "*")
	for _, r := range out {
		r.Strings = append(r.Strings, all.Strings...)
		for _, p := range slices.Concat(r.Patterns, r.Strings) {
			p.re, p.prefix = regexp.MustCompile(p.Match), begins(p.Match)
		}
	}
	return out
}()

// sameAs are the languages that use the libraries of another.
var sameAs = map[string]string{srclang.TypeScript: srclang.JavaScript, srclang.Scala: srclang.Java, srclang.Kotlin: srclang.Java, srclang.ObjectiveC: srclang.C}

type options struct {
	// Tests and dependencies are not analyzed unless they are asked for.
	Tests        bool `yaml:"tests"`
	Dependencies bool `yaml:"dependencies"`
	// MaxSize is that of the longest file that is read.
	MaxSize int64 `yaml:"max_size"`
}

// objectiveC is what almost every file of Objective-C has.
var objectiveC = regexp.MustCompile(`(?m)^\s*(?:#\s*(?:import|include)|@(?:import|implementation|interface|protocol|class)\b)`)

type detector struct {
	options
	project *project
}

// Factory creates the detector.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	d := detector{options{MaxSize: maxSize}, &project{files: map[string]func() *summary{}, trees: map[string]func() map[string][]string{}}}
	if err := plugin.DecodeConfig(cfg, &d.options); err != nil {
		return nil, err
	}
	if d.MaxSize < 1 || d.MaxSize > 256<<20 {
		return nil, errors.New("max_size must be between 1 and 268435456 bytes")
	}
	return d, nil
}

func (detector) Name() string  { return Name }
func (detector) Offline() bool { return true }

func (d detector) Match(f plugin.FileInfo) bool {
	l := srclang.Of(f.Name())
	if s := sameAs[l]; s != "" {
		l = s
	}
	// The code of the libraries that implement cryptography is how they work, not a use of it.
	return catalog[l] != nil && (d.Tests || !srclang.Test(f.Path)) && (d.Dependencies || !srclang.Dependency(f.Path)) && !kb.JavaLibrary(f.Path)
}

func (d detector) Detect(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, d.MaxSize)
	if err != nil {
		return nil, err
	}
	f := in.File()
	src := decode(b)
	lang, language := languages(f.Name())
	if language == srclang.ObjectiveC {
		if !objectiveC.MatchString(src) {
			return &model.Partial{}, nil // MATLAB and others have files with the same extension
		}
		language = srclang.C
	}
	m := newMatcher(src, language, lang)
	m.location = f.Location
	m.scope = &scope{d.project, in.Tree(), strings.TrimSuffix(f.Location, f.Path), f.Path, d.options}
	m.run()
	return m.out, nil
}

func newMatcher(src, syntax, language string) *matcher {
	m := &matcher{syntax: syntax, file: parse(src, syntax), rules: catalog[language], language: language, lower: strings.ToLower(src), out: &model.Partial{}, seen: map[string]bool{}, used: map[token]bool{}}
	if m.rules == nil {
		m.rules = &rules{}
	}
	m.bouncy = m.rules.BouncyCastle && strings.Contains(m.lower, "bouncycastle")
	m.typed = m.rules.Types != nil && strings.Contains(src, m.rules.TypesOf)
	m.globals = m.rules.Globals
	if language == srclang.Java {
		m.variable = m.variables()
	}
	for _, p := range m.rules.Strings {
		if m.has(p.Of) {
			m.strings = append(m.strings, p)
		}
	}
	for _, p := range m.rules.Patterns {
		if m.has(p.Of) {
			m.patterns = append(m.patterns, p)
		}
	}
	return m
}

// unread is a name, and what decides whether a pattern can have it.
type unread struct {
	name                string
	full, call, generic bool
}

// pattern looks for a name in the patterns, those of the full names or the others.
func (m *matcher) pattern(name string, full, call, generic bool) (rule, bool) {
	key := unread{name, full, call, generic}
	if m.unknown[key] {
		return rule{}, false
	}
	for _, p := range m.patterns {
		if p.Full != full || p.Generic && !generic {
			continue
		}
		if r, ok := p.read(name, call); ok {
			return r, true
		}
	}
	if m.unknown == nil {
		m.unknown = map[unread]bool{}
	}
	m.unknown[key] = true
	return rule{}, false
}

// has reports whether the file has one of the texts, or none is needed.
func (m *matcher) has(texts []string) bool {
	return len(texts) == 0 || slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(m.lower, s) })
}

// module returns a full name with the main name of its module.
func (r *rules) module(name string) string {
	for range 3 {
		found := false
		for end := len(name); end > 0; end = strings.LastIndexAny(name[:end], "./") {
			if to, ok := r.Modules[name[:end]]; ok {
				name, found = to+name[end:], true
				break
			}
		}
		if !found {
			break
		}
	}
	return name
}

// decode returns the text of a file: Visual Studio also writes UTF-16.
func decode(b []byte) string {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(b, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(b, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return strings.TrimPrefix(string(b), "\ufeff")
	}
	u := make([]uint16, 0, len(b)/2)
	for b = b[2:]; len(b) > 1; b = b[2:] {
		u = append(u, order.Uint16(b))
	}
	return string(utf16.Decode(u))
}

type matcher struct {
	*file
	rules    *rules
	syntax   string
	language string
	location string
	// scope finds the other files; nil if they are not looked at.
	scope *scope
	// takes are the functions of the file that give a parameter to a library, by name, and
	// takesAt where they are.
	takes   map[string][]taken
	takesAt map[string][]int
	// variable has the class of the variables, for Java.
	variable map[string]string
	// given are the places where a name is given a value, for Java; nil until they are needed.
	given    map[string][]int
	lower    string // the code in lower case
	bouncy   bool
	typed    bool
	patterns []*pattern
	strings  []*pattern
	// unknown are the names that no pattern has: a file repeats the same ones.
	unknown map[unread]bool
	c       *matcher // for the functions of C, in Swift; nil until it is needed
	out     *model.Partial
	seen    map[string]bool
	// used are the strings whose use is known: they are not candidates for another.
	used map[token]bool
	// tables are the long lists of C; nil until they are looked for.
	tables []span
}

// table is what is added to the name of what is called in a long list.
const table = ", in a table"

// add reports an asset. api is what the code calls, "" if it is only a name.
func (m *matcher) add(a *model.CryptoAsset, line int, context, api string) {
	key := a.ID + "@" + strconv.Itoa(line)
	if m.seen[key] {
		return
	}
	m.seen[key] = true
	api = strings.TrimSuffix(api, table)
	if api != "" && !strings.Contains(api, ".") { // a class that is known by its name alone
		if full := m.resolve(api); len(full) == 1 {
			api = full[0]
		}
	}
	a.Evidence = []model.Evidence{{Location: m.location, Line: line, Context: context, API: api, FoundBy: Name}}
	m.out.AddAsset(a)
}

// definitions are the words before a name that is defined, not used.
var definitions = []string{"def", "function", "func", "fn", "fun", "class", "interface", "struct", "trait", "enum", "module", "type"}

// newer are the same in Swift, Dart and Elixir, where the others are not enough. In the others
// they can be before a name that is used.
var newer = []string{"defp", "defmacro", "defmacrop", "defmodule", "defimpl", "defprotocol", "extension", "protocol", "mixin", "typealias", "typedef", "actor", "case", "library", "part"}

func (m *matcher) defined(i int) bool {
	p := m.at(i - 1)
	if (m.language == srclang.Swift || m.language == srclang.Dart) && p.kind == punct && (p.text == "(" || p.text == ",") && m.is(m.tokens[i].end, ":") {
		return true // the name of an argument
	}
	if m.language == srclang.Swift && m.is(i-1, ".") && m.is(i-2, "case") {
		return true // what a switch accepts
	}
	return p.kind == ident && (slices.Contains(definitions, p.text) || slices.Contains(newer, p.text) && slices.Contains([]string{srclang.Swift, srclang.Dart, srclang.Elixir}, m.language))
}

func (m *matcher) run() {
	var open []pending
	for i := 0; i < len(m.tokens); i++ {
		t := m.tokens[i]
		if t.kind == str && !t.dynamic && !m.skip[i] {
			for _, p := range m.strings {
				if r, ok := p.read(t.text, false); ok {
					m.used[token{text: t.text, line: t.line}] = true
					for _, a := range r.found {
						m.add(a.Asset(), t.line, fmt.Sprintf("%q", t.text), "")
					}
					if a, ok := kb.TLS(r.TLS); ok {
						m.add(a, t.line, fmt.Sprintf("%q", t.text), "")
					}
					break
				}
			}
		}
		if t.path == "" || m.skip[i] || m.defined(i) {
			continue
		}
		if m.language == srclang.C && m.at(i-1).kind == ident && m.at(i-1).text != "return" && m.at(i-1).text != "else" && !m.keyType(i) || m.is(i, "define") {
			continue // a declaration: the type is before the name
		}
		if parts := strings.Split(t.path, "."); len(parts) > 1 && tink.MatchString(parts[len(parts)-2]) {
			if as := kb.Tink(parts[len(parts)-1]); as != nil {
				for _, a := range as {
					m.add(a.Asset(), t.line, t.path, m.resolve(t.path)[0])
				}
				continue
			}
		}
		name, r, ok := m.rule(i)
		if !ok || modeName.MatchString(t.path[strings.LastIndexByte(t.path, '.')+1:]) {
			continue
		}
		open = append(open, m.apply(i, name, m.appleKey(i, r))...)
	}
	m.implemented()
	m.foreign()
	m.webAuthn()
	m.callers()
	m.candidates(open)
	m.javaNames()
}

// webAuthn reads the algorithms of WebAuthn, which are numbers: {type: "public-key", alg: -7}.
func (m *matcher) webAuthn() {
	if !m.has([]string{"public-key", "webauthn", "fido2"}) {
		return
	}
	add := func(i int) {
		if n := m.at(i + 1); m.is(i, "-") && n.kind == number {
			if a, ok := kb.COSE(n.text); ok {
				m.add(a.Asset(), n.line, "-"+n.text+", an algorithm of COSE", "")
			}
		}
	}
	for i, t := range m.tokens {
		if m.skip[i] || !slices.Contains(coseKeys, t.text) {
			continue
		}
		k := i + 1
		if !m.is(k, ":") && !m.is(k, "=>") && !m.is(k, "=") {
			continue
		}
		if k++; !m.is(k, "[") {
			add(k)
			continue
		}
		for end := m.closing(k); k < end; k++ {
			if m.is(k, "[") || m.is(k, ",") {
				add(k + 1)
			}
		}
	}
}

// coseKeys are the names before the numbers of COSE.
var coseKeys = []string{"alg", "supportedAlgorithmIDs", "cryptoParams"}

// webCrypto is the full name of a variable with the Web Cryptography API.
const webCrypto = "webcrypto.subtle"

// rule returns the meaning of the name at i.
func (m *matcher) rule(i int) (string, rule, bool) {
	t := m.tokens[i]
	if m.language == srclang.Java {
		if name, r, ok := m.javaUse(i); ok {
			return name, r, true
		}
	}
	for _, full := range m.resolve(t.path) {
		main := m.rules.module(full)
		if m.language == srclang.Go {
			main = kb.GoPath(full)
		}
		for name := main; name != ""; name = cut(name) {
			if r, ok := m.rules.Names[name]; ok {
				return full, r, true
			}
			if r, ok := m.pattern(name, true, m.is(t.end, "("), m.is(t.end, "<")); ok {
				return full, r, true
			}
		}
		if m.language == srclang.Go && !(strings.HasPrefix(main, "crypto/tls.") && m.label(i)) {
			if as := kb.Go(main); as != nil {
				return full, rule{found: as}, true
			}
		}
	}
	name := t.path
	if full := m.resolve(name); len(full) == 1 && strings.HasPrefix(full[0], webCrypto) {
		name = full[0]
	}
	if m.language == srclang.C {
		name = strings.TrimPrefix(name, "wolfSSL_") // the rest is a name of OpenSSL
	}
	member := strings.HasPrefix(name, ".")
	_, _, choice := m.member(i - 1) // .sha256 of Swift, not the method of a value
	parts := strings.Split(strings.TrimPrefix(name, "."), ".")
	call := m.is(t.end, "(") || m.is(t.end, "?.") && m.is(t.end+1, "(") || m.macro(i)
	for from := range parts {
		for to := len(parts); to > from; to-- {
			name := strings.Join(parts[from:to], ".")
			if to-from == 1 && (member || from > 0 && m.language != srclang.CSharp && m.language != srclang.Java || to == len(parts) && !call && name != strings.ToUpper(name) || to < len(parts) && m.language == srclang.PHP) {
				continue // a name alone means something only if it is called, or a constant
			}
			if r, ok := m.rules.Suffixes[name]; ok && (call || !r.Call) && m.has(r.Of) {
				return name, r, true
			}
		}
	}
	last := parts[len(parts)-1]
	if next := m.at(t.end); m.typed && !member && next.kind == ident && next.text != "is" && next.text != "as" {
		if r, ok := m.rules.Types[last]; ok {
			return last, r, true
		}
	}
	if r, ok := m.pattern(last, false, call, m.is(t.end, "<")); ok {
		return last, r, true
	}
	if r, ok := m.rules.Methods[last]; ok && call && !choice && (member || len(parts) > 1) && m.has(m.rules.MethodsOf[last]) {
		return last, r, true
	}
	if m.bouncy {
		for k, p := range parts {
			if k == len(parts)-1 && !call {
				break // only a type
			}
			if a, ok := kb.BouncyCastle(p); ok {
				return p, rule{found: []kb.Algorithm{a}}, true
			}
		}
	}
	if m.language == srclang.Swift && len(parts) == 1 && !member && ofC.MatchString(last) {
		// Swift calls the functions of C as they are.
		if m.c == nil {
			m.c = &matcher{file: m.file, rules: catalog[srclang.C], language: srclang.C, lower: m.lower}
			for _, p := range m.c.rules.Patterns {
				if m.has(p.Of) {
					m.c.patterns = append(m.c.patterns, p)
				}
			}
		}
		return m.c.rule(i)
	}
	return "", rule{}, false
}

// ofC are the names of the functions and of the constants of C, that have the one of the library.
var ofC = regexp.MustCompile(`^(?:k?CC[A-Z_]|kSec|kTLS|kSSL|[A-Za-z][A-Za-z0-9]*_)\w+$`)

// macro reports whether the name at i is called without brackets, in the way of what adds
// something to a class of Ruby: encrypts :email.
func (m *matcher) macro(i int) bool {
	next := m.at(m.tokens[i].end)
	return m.language == srclang.Ruby && m.first(i) && next.kind == str && next.line == m.tokens[i].line
}

// label reports whether the constant at i is there only to give it a name, in a map of Go:
// "p256": tls.CurveP256, or tls.CurveP256: "p256".
func (m *matcher) label(i int) bool {
	t, name := m.tokens[i], token{}
	switch {
	case m.is(i-1, ":"):
		name = m.at(i - 2)
	case m.is(t.end, ":"):
		name = m.at(t.end + 1)
	}
	return name.kind == str && len(name.text) > 2 && strings.Contains(strings.ToLower(t.path), strings.ToLower(name.text))
}

func cut(name string) string {
	i := strings.LastIndexByte(name, '.')
	if i < 0 {
		return ""
	}
	return name[:i]
}

// appleKey adds to the type of a key of Security the size that is beside it, in the same list of
// attributes: the curve of an elliptic key is there too.
func (m *matcher) appleKey(i int, r rule) rule {
	if !strings.HasPrefix(m.tokens[i].text, "kSecAttrKeyType") || len(r.found) != 1 {
		return r
	}
	found, near := r, 40
	for k := max(0, i-near); k < min(i+near, len(m.tokens)); k++ {
		if max(k-i, i-k) >= near || !m.is(k, "kSecAttrKeySizeInBits") || m.around(k) != m.around(i) {
			continue
		}
		for n := max(0, k-8); n < min(k+8, len(m.tokens)); n++ { // [d setObject:@2048 forKey:(id)kSecAttrKeySizeInBits]
			bits, err := strconv.Atoi(m.tokens[n].text)
			if m.tokens[n].kind != number || err != nil || bits < 192 {
				continue
			}
			a := r.found[0].WithSize(bits)
			if r.found[0].Name == "EC" {
				var ok bool
				if a, ok = kb.Find("EC-P-" + strconv.Itoa(bits)); !ok {
					continue
				}
			}
			found, near = rule{found: []kb.Algorithm{a}}, max(k-i, i-k)
			break
		}
	}
	return found
}

// pending is a name that the code around the call does not say.
type pending struct {
	as, api string
	line    int
	known   bool // the rest of the algorithm is known
}

// tink are the names that the templates of the keys of Tink are members of.
var tink = regexp.MustCompile(`^(?:Predefined\w+Parameters|\w*KeyTemplates|\w*key_templates)$`)

func (m *matcher) apply(i int, api string, r rule) (pend []pending) {
	line := m.tokens[i].line
	if r.Constants != nil {
		r = m.constant(i, r)
	}
	if m.language == srclang.Elixir && strings.HasPrefix(api, ":crypto.mac") {
		r = m.erlangMAC(i, r)
	}
	if end := m.tokens[i].end; m.language == srclang.Swift && m.is(end, "<") { // HMAC<SHA256>
		if as := map[string]string{"HMAC": kb.APIMAC, "HKDF": kb.APIHKDF}[r.Alg]; as != "" {
			hash := m.at(end + 1).path
			if a, ok := kb.API(as, hash[strings.LastIndexByte(hash, '.')+1:]); ok {
				r.Alg, r.found = "", []kb.Algorithm{a}
			}
		}
	}
	if r.Join {
		name := r.Alg
		for _, a := range m.arguments(i) {
			for _, v := range m.value(a) {
				name += "-" + v.text
			}
		}
		if a, ok := kb.API(kb.APICipher, name); ok {
			r.Alg, r.found = "", []kb.Algorithm{a}
		}
	}
	if m.inTable(i) {
		api += table
	}
	if r.TLS != "" {
		if a, ok := kb.TLS(r.TLS); ok {
			m.add(a, line, api, api)
		}
	}
	if r.Run != "" {
		m.add(kb.Unresolved(kb.Service(r.Run), model.Evidence{}), line, api, api)
	}
	if r.As != "" {
		found, open := m.named(i, api, r)
		if found && r.As != kb.APIHash {
			return nil // it says more than the algorithm of the rule
		}
		defer func() { pend = open }()
	}
	if r.Hash != nil || r.HashKey != nil {
		m.named(i, api, rule{As: kb.APIHash, Arg: r.Hash, Key: r.HashKey, Quiet: true})
	}
	if r.Alg != "" || r.found != nil {
		algs := slices.Clip(r.found)
		for _, name := range strings.Fields(r.Alg) {
			a, _ := kb.Find(name) // the tests check that it is known
			algs = append(algs, a)
		}
		for _, a := range algs {
			if a.Mode == "" && a.Primitive == "block-cipher" {
				if b, ok := kb.Find(a.Name + "-" + m.mode(i)); ok {
					a = b
				}
			}
			for _, x := range m.variants(i, a, r) {
				m.add(x.Asset(), line, api, api)
			}
		}
	}
	return nil
}

// erlangMAC reads the kind of :crypto.mac(:hmac, :sha256, key, data): only HMAC has a hash.
func (m *matcher) erlangMAC(i int, r rule) rule {
	first := 0
	kinds, _ := m.argument(i, &first, nil)
	for _, k := range kinds {
		switch k.text {
		case "cmac":
			return rule{Alg: "AES-CMAC"}
		case "poly1305":
			return rule{Alg: "Poly1305"}
		case "siphash":
			return rule{Alg: "SipHash"}
		}
	}
	return r
}

// constant reads the rule of a call whose argument is a constant of the library. If it is not
// there the rule stays as it is; if it is not known, only the family of the algorithm is.
func (m *matcher) constant(i int, r rule) rule {
	args := m.arguments(i)
	pos := *r.Arg
	names := r.Constants
	r.Arg, r.Constants = nil, nil
	if pos >= len(args) {
		return r
	}
	var out []string
	see := func(s span) {
		for k := s.from; k < s.to; k++ {
			t := m.tokens[k]
			if alg := names[t.text[strings.LastIndexByte(t.text, '\\')+1:]]; alg != "" && t.kind != str && !slices.Contains(out, alg) {
				out = append(out, alg)
			}
		}
	}
	a := args[pos]
	see(a)
	if t := m.tokens[a.from]; len(out) == 0 && t.path != "" && t.end == a.to { // a variable
		here := m.around(i)
		for k := range m.tokens {
			if t.text == m.tokens[k].text && m.tokens[k].kind == ident && m.is(k+1, "=") && (m.around(k) == here || t.path != t.text) {
				see(span{k + 2, m.until(k+2, min(k+20, len(m.tokens)))})
			}
		}
	}
	if len(out) == 0 {
		out = []string{names["?"]}
	}
	r.Alg = strings.Join(out, " ")
	return r
}

// named finds the algorithms that an argument of the call names, and reports whether there
// are any.
func (m *matcher) named(i int, api string, r rule) (bool, []pending) {
	line := m.tokens[i].line
	m.takesParameter(i, api, r)
	vals, there := m.argument(i, r.Arg, r.Key)
	if there && len(vals) == 0 {
		if s, ok := m.place(i, r); ok {
			vals = m.imported(s)
		}
	}
	if r.As == kb.APIHash && len(vals) > 0 && !slices.ContainsFunc(vals, func(v token) bool { return v.dynamic || !notCrypto.MatchString(v.text) }) {
		return false, nil
	}
	for _, k := range r.Also {
		more, ok := m.argument(i, nil, []string{k})
		vals, there = append(slices.Clip(vals), more...), there || ok
	}
	if !there {
		if r.Default == "" {
			return false, nil
		}
		vals = []token{{kind: str, text: r.Default, line: line}}
	}
	found, quiet := false, r.Quiet
	for _, v := range vals {
		if v.kind != str {
			continue
		}
		// What is said already where it is written, a key that is only bytes, and the choice of
		// no key management.
		quiet = quiet || v.known && len(kb.Names(r.As, v.text)) == 0 || slices.Contains([]string{"oct", "OKP", "dir", "none"}, v.text)
		for _, a := range algorithms(r.As, v, len(vals) > 1 || r.Quiet) {
			found = true
			m.used[token{text: v.text, line: v.line}] = true
			if a.Algorithm == nil { // a version of TLS
				m.add(a, line, api+" "+v.text, api)
				continue
			}
			alg := kb.Algorithm{Name: a.Name, OID: a.OID, Algorithm: *a.Algorithm}
			for _, x := range m.variants(i, alg, r) {
				m.add(x.Asset(), line, api+" "+v.text, api)
			}
		}
	}
	if found {
		return true, nil
	}
	if quiet {
		if r.As == kb.APIBotan { // the names of Botan can be in another function of the file
			return false, []pending{{r.As, api, line, true}}
		}
		return false, nil
	}
	return false, []pending{{r.As, api, line, r.Alg != ""}}
}

// placeholder is what the functions that format strings replace.
var placeholder = regexp.MustCompile(`\{\w*\}|%[sdv]`)

// algorithms are those of a name. If it is one of many, or can be something else, those that do
// not fit the service are of another variable with the same name.
func algorithms(as string, v token, many bool) []*model.CryptoAsset {
	var out []*model.CryptoAsset
	if s, ok := strings.CutPrefix(as, kb.APIJava); ok {
		if v.dynamic {
			for _, a := range kb.JavaPart(s, v.text) {
				out = append(out, a.Asset())
			}
			return out
		}
		if s == "SSLContext" {
			if a, ok := kb.TLS(v.text); ok {
				out = append(out, a)
			}
			return out
		}
		for _, a := range kb.Java(s, v.text) {
			if many && a.Name == v.text && a.Family == "" {
				continue
			}
			out = append(out, a.Asset())
		}
		return out
	}
	if as == kb.APITLS {
		if a, ok := kb.TLS(v.text); ok {
			out = append(out, a)
		}
		return out
	}
	name := placeholder.ReplaceAllString(v.text, "")
	if v.dynamic || name != v.text {
		name = strings.Trim(strings.ReplaceAll(name, "--", "-"), "-")
		if strings.EqualFold(name, "sha") {
			return nil // any of them, not SHA-1
		}
	}
	for _, a := range kb.Names(as, name) {
		out = append(out, a.Asset())
	}
	return out
}

// webNames are the names of Web Cryptography that are not also words or names of others.
var webNames = regexp.MustCompile(`^(?:RSASSA-PKCS1-v1_5|RSA-PSS|RSA-OAEP|ECDSA|ECDH|HMAC|PBKDF2|HKDF|X25519|Ed25519|AES-(?:GCM|CBC|CTR|KW)|ML-(?:KEM|DSA)-\d+)$`)

// candidates looks for the names of what is chosen at run time among the strings of the same
// file: a table of the algorithms is often there.
func (m *matcher) candidates(open []pending) {
	done := map[string]bool{}
	var near []token // the same name can be for more calls: it is used after all of them
	for _, p := range open {
		java := strings.HasPrefix(p.as, kb.APIJava)
		if !p.known {
			m.add(kb.Unresolved(kb.Service(p.as), model.Evidence{}), p.line, p.api, p.api)
		}
		if done[p.as] {
			continue
		}
		done[p.as] = true
		for i, t := range m.tokens {
			if t.kind != str || t.dynamic || m.skip[i] || m.used[token{text: t.text, line: t.line}] {
				continue
			}
			if p.as == kb.APIWeb && !webNames.MatchString(t.text) {
				continue
			}
			names := kb.Names
			if java {
				names = func(_, name string) []kb.Algorithm { return m.javaCandidate(p.as, name) }
			}
			for _, a := range names(p.as, t.text) {
				near = append(near, token{text: t.text, line: t.line})
				m.add(a.Asset(), t.line, fmt.Sprintf("%q, near %s that takes the name at run time", t.text, p.api), p.api)
			}
		}
	}
	for _, t := range near {
		m.used[t] = true
	}
}

// variants applies the size and the curve of a key.
func (m *matcher) variants(i int, a kb.Algorithm, r rule) []kb.Algorithm {
	var out []kb.Algorithm
	if r.Size != nil || r.SizeKey != nil {
		vals, _ := m.argument(i, r.Size, r.SizeKey)
		for _, v := range vals {
			if bits, ok := strings.CutPrefix(v.text, "bits"); ok { // .bits2048 of Swift
				v.text, v.kind = bits, number
			}
			if n, err := strconv.Atoi(v.text); err == nil && v.kind == number && n >= 128 && n <= 32768 {
				out = append(out, a.WithSize(n))
			}
		}
	}
	if r.Curve != nil || r.CurveKey != nil {
		vals, _ := m.argument(i, r.Curve, r.CurveKey)
		for _, v := range vals {
			if b := a.WithCurve(v.text); v.kind == str && b.Name != a.Name {
				out = append(out, b)
			}
		}
	}
	if out == nil {
		return []kb.Algorithm{a}
	}
	return out
}

var modeName = regexp.MustCompile(`^MODE_([A-Z]+)$`)

// mode returns the mode of operation of the cipher at i: that in its arguments, or beside it
// in the same brackets, as in Cipher(AES(key), CBC(iv)).
func (m *matcher) mode(i int) string {
	if (m.language == srclang.C || m.language == srclang.Rust) && m.is(i-1, "<") { // GCM<AES>
		for k := i - 2; k >= max(0, i-4); k-- { // also CTR_Mode<ns::AES>
			if m.tokens[k].path != "" {
				if _, r, ok := m.rule(k); ok && r.Mode != "" {
					return r.Mode
				}
				break
			}
		}
	}
	if m.language == srclang.Dart && m.is(i-1, "(") { // CBCBlockCipher(AESEngine())
		for k := i - 2; k >= max(0, i-4); k-- {
			if m.tokens[k].path != "" && m.tokens[k].end == i-1 {
				if _, r, ok := m.rule(k); ok && r.Mode != "" {
					return r.Mode
				}
			}
		}
	}
	start := m.tokens[i].end
	if m.is(i-1, "(") && m.is(i-2, "CCAlgorithm") { // CCAlgorithm(kCCAlgorithmAES), of Swift
		start++
	}
	end := len(m.tokens)
	for depth, k := 0, start; k < min(start+80, len(m.tokens)); k++ {
		if t := m.tokens[k]; t.kind == punct {
			switch t.text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			case ";":
				depth = -1
			}
		}
		if depth < 0 {
			end = k
			break
		}
		if depth == 0 && k > start && m.at(k).line > m.at(k-1).line && m.at(k-1).text == ")" {
			end = k // another statement
			break
		}
	}
	for k := start; k < min(end, start+80); k++ {
		t := m.tokens[k]
		if t.path == "" {
			continue
		}
		if s := modeName.FindStringSubmatch(t.path[strings.LastIndexByte(t.path, '.')+1:]); s != nil {
			return s[1]
		}
		if _, r, ok := m.rule(k); ok && r.Mode != "" {
			return r.Mode
		} else if ok && (r.Alg != "" || r.found != nil) {
			return ""
		}
	}
	return ""
}

// span is a part of the tokens.
type span struct{ from, to int }

// arguments returns those of the call to the name at i.
func (m *matcher) arguments(i int) []span {
	start := i
	i = m.tokens[i].end
	if m.is(i, ")") && m.is(start-1, ",") && m.is(start-2, "0") && m.is(start-3, "(") {
		i++ // (0, crypto.createHash)("md5") of the compilers of JavaScript
	}
	for m.is(i, "!") || m.is(i, "?.") { // a macro of Rust, a call of JavaScript
		i++
	}
	if m.is(i, "<") || m.is(i, "::") && m.is(i+1, "<") { // the types
		for k := i; k < i+20; k++ {
			if m.is(k, ">") {
				i = k + 1
				break
			}
		}
	}
	end := 0
	switch {
	case m.is(i, "("):
		i++
		end = m.closing(i-1) - 1
	case (m.language == srclang.Ruby || m.language == srclang.Elixir) && m.at(i).line == m.at(i-1).line && (m.at(i).kind == str || m.at(i).kind == number || m.at(i).kind == ident):
		end = m.line(i)
	default:
		return nil
	}
	var out []span
	if m.piped(start) {
		first := span{i, i}
		// :sha256 |> :crypto.hash(data): only a value alone, not the end of an expression.
		if at := start - 3; at >= 0 && m.tokens[at].kind == str && (at == 0 || m.at(at-1).line < m.tokens[at].line || m.is(at-1, "=") || m.is(at-1, "(")) {
			first = span{at, at + 1}
		}
		out = append(out, first)
	}
	from := i
	for k := i; k < end; k++ {
		if t := m.tokens[k]; t.kind == punct {
			if strings.Contains("([{", t.text) {
				k = m.closing(k) - 1
			} else if t.text == "," {
				out = append(out, span{from, k})
				from = k + 1
			}
		}
	}
	if from < end {
		out = append(out, span{from, end})
	}
	return out
}

// piped reports whether the first argument of the call at i is before it: text |> hash(key).
func (m *matcher) piped(i int) bool {
	return m.language == srclang.Elixir && m.is(i-1, ">") && m.is(i-2, "|")
}

// argument returns the values of an argument, given by name or by position. The second result
// is false if it is not there.
func (m *matcher) argument(i int, pos *int, keys []string) ([]token, bool) {
	args := m.arguments(i)
	if len(args) == 0 {
		return nil, false
	}
	assigns := func(k int) bool { return m.is(k, "=") || m.is(k, ":") || m.is(k, "=>") }
	if len(keys) > 0 {
		for k := args[0].from; k < args[len(args)-1].to; k++ {
			if t := m.tokens[k]; t.kind != number && t.kind != punct && slices.Contains(keys, t.text) && assigns(k+1) {
				return m.value(span{k + 2, m.until(k+2, args[len(args)-1].to)}), true
			}
		}
	}
	if pos == nil || *pos >= len(args) || *pos < -len(args) {
		return nil, false
	}
	a := args[(*pos+len(args))%len(args)] // -1 is the last
	if m.tokens[a.from].kind == ident && assigns(a.from+1) && len(keys) > 0 {
		return nil, false // another one, by name
	}
	return m.value(a), true
}

// until returns the end of an expression: a comma, or the end of the brackets.
func (m *matcher) until(k, end int) int {
	for ; k < end; k++ {
		if t := m.tokens[k]; t.kind == punct {
			if strings.Contains("([{", t.text) {
				k = m.closing(k) - 1
			} else if strings.Contains(",)]}", t.text) {
				break
			}
		}
	}
	return min(k, end)
}

// value returns the constants that an expression can be.
func (m *matcher) value(s span) []token {
	if s.from >= s.to {
		return nil
	}
	if t := m.tokens[s.from]; t.path != "" && t.end == s.to {
		if c := m.lookup(t.path, s.from); c != nil && !slices.ContainsFunc(c, func(t token) bool { return t.dynamic }) {
			return c
		}
	}
	if text, ok := m.text(s, 0); ok {
		return []token{{kind: str, text: text, line: m.tokens[s.from].line}}
	} else if text != "" {
		return []token{{kind: str, text: text, line: m.tokens[s.from].line, dynamic: true}}
	}
	if t := m.tokens[s.from]; t.path != "" && t.end == s.to {
		if c := m.lookup(t.path, s.from); c != nil {
			return c
		}
	}
	if (m.is(s.from, "[") || m.is(s.from, "(") || m.is(s.from, "{") && m.language == srclang.Elixir) && m.closing(s.from) == s.to {
		return m.values(s.from)
	}
	if k := m.elements(s.from); k > 0 && m.closing(k) == s.to {
		return m.list(k)
	}
	var out []token
	joined, fixed := false, ""
	for k := s.from; k < s.to; k++ {
		t := m.tokens[k]
		if v, next, ok := m.member(k); ok {
			if t.path != "" {
				if _, r, ok := m.rule(k); ok && r.text() != "" {
					v.text, v.known = r.text(), true
				}
			}
			v, _ = m.nested(v, next)
			out = append(out, v)
			if k = next - 1; m.is(next, "(") {
				k = m.closing(next) - 1
			}
			continue
		}
		if t.kind == punct && strings.Contains("([{", t.text) && t.text != "" {
			k = m.closing(k) - 1
			continue
		}
		joined = joined || t.dynamic || m.is(k, "+")
		if t.kind == str || t.kind == number {
			out = append(out, t)
			fixed += t.text
		} else if t.path != "" { // hashlib.sha256, given as a function
			if _, r, ok := m.rule(k); ok && r.text() != "" {
				out = append(out, token{kind: str, text: r.text(), line: t.line, known: true})
			} else if ok && r.As != "" && m.language == srclang.Dart { // PBKDF2KeyDerivator(HMac(SHA256Digest(), 64))
				vals, _ := m.argument(k, r.Arg, r.Key)
				for _, v := range vals {
					v.known = true
					out = append(out, v)
				}
			}
		}
	}
	if joined && len(out) > 0 {
		return []token{{kind: str, text: fixed, line: out[0].line, dynamic: true}}
	}
	return out
}
