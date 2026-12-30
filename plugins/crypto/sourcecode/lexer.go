package sourcecode

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/joeg-ita/chark/internal/srclang"
)

type kind uint8

const (
	ident kind = iota
	str
	number
	punct
)

// token is a word of the code. Comments are not there. The value of a string has no quotes.
type token struct {
	kind kind
	text string
	line int
	// dynamic is set for a string made at run time, such as `aes-${bits}-gcm`: the text is
	// only its fixed part.
	dynamic bool
	// raw is the whole text of a dynamic string, with the names inside.
	raw string
	// known is set for an algorithm that the code names in another way, read as a string.
	known bool
	// path is the dotted name that begins here, and end the index after it. Only for the first
	// identifier of a name.
	path string
	end  int
	// column is where the token begins on its line, for the languages where it matters.
	column int
	// field is set for @name of Ruby.
	field bool
}

// syntax is what changes from a language to another.
type syntax struct {
	hash       bool // # begins a comment
	slashes    bool // // and /* */
	triple     bool // """ and '''
	backtick   bool // `
	templates  bool // ${} in backticks
	symbols    bool // :a and %w[a b] of Ruby
	regex      bool // /a'b/
	apostrophe byte // what ' begins: 's' a string, 'c' a character, 'r' as in Rust
	verbatim   bool // @"" of C#
	separators []string
	inserts    *regexp.Regexp // code in the strings with "
	// code begins a part of a string that is code: \( of Swift, ${ of Dart, #{ of Elixir.
	code  string
	atoms bool // :a, :"a", ~w(a b) and ?a of Elixir
	lines bool // a string can be on more than one line
	// choices is set if a . can begin a name: return .sha256.
	choices bool
}

// format is what is replaced in the strings with a prefix: f"{x}" of Python, $"{x}" of C#.
var format = regexp.MustCompile(`\{[^{}]*\}`)

var syntaxes = map[string]syntax{
	srclang.Python:     {hash: true, triple: true, apostrophe: 's', separators: []string{"."}},
	srclang.JavaScript: {slashes: true, backtick: true, templates: true, regex: true, apostrophe: 's', separators: []string{"?.", "."}},
	srclang.CSharp:     {slashes: true, triple: true, apostrophe: 'c', verbatim: true, separators: []string{"?.", "."}},
	srclang.Java:       {slashes: true, triple: true, apostrophe: 'c', separators: []string{"."}},
	srclang.Kotlin:     {slashes: true, triple: true, apostrophe: 'c', separators: []string{"?.", "."}, inserts: regexp.MustCompile(`\$\{[^}]*\}|\$\w+`)},
	srclang.Go:         {slashes: true, backtick: true, apostrophe: 'c', separators: []string{"."}},
	srclang.Rust:       {slashes: true, apostrophe: 'r', separators: []string{"::", "."}},
	srclang.C:          {slashes: true, apostrophe: 'c', separators: []string{"::", ".", "->"}},
	srclang.PHP:        {slashes: true, hash: true, apostrophe: 's', separators: []string{"::", "->", "\\"}, inserts: regexp.MustCompile(`\{\$[^}]*\}|\$\{[^}]*\}|\$\w+`)},
	srclang.Ruby:       {hash: true, symbols: true, apostrophe: 's', separators: []string{"::", "&.", "."}, inserts: regexp.MustCompile(`#\{[^}]*\}`)},
	srclang.Swift:      {slashes: true, triple: true, separators: []string{"?.", "."}, code: `\(`, choices: true},
	srclang.Dart:       {slashes: true, triple: true, apostrophe: 's', separators: []string{"?.", "."}, inserts: regexp.MustCompile(`\$\w+`), code: "${"},
	srclang.Elixir:     {hash: true, triple: true, apostrophe: 's', separators: []string{"."}, code: "#{", atoms: true, lines: true},
}

type lexer struct {
	syntax
	src    string
	pos    int
	line   int
	begin  int // of the line
	column int
	tokens []token
	// braces has the depth of the templates that are open.
	braces []int
	depth  int // of the strings with code inside, that contain each other
	// format is set after the prefix of a string with code inside.
	format bool
}

// lex splits the code in tokens. It never fails: what is not understood ends at the end of
// the line, so a mistake does not spread to the rest of the file.
func lex(src string, s syntax) []token {
	l := &lexer{syntax: s, src: src, line: 1}
	for l.pos < len(l.src) {
		l.next()
	}
	l.names()
	return l.tokens
}

func (l *lexer) has(s string) bool { return strings.HasPrefix(l.src[l.pos:], s) }

// skip moves to the end of the first s, or of the code.
func (l *lexer) skip(from int, s string) string {
	start := l.pos + from
	i := strings.Index(l.src[min(start, len(l.src)):], s)
	end, next := len(l.src), len(l.src)
	if i >= 0 {
		end, next = start+i, start+i+len(s)
	}
	text := l.src[min(start, len(l.src)):end]
	l.line += strings.Count(l.src[l.pos:next], "\n")
	l.pos = next
	return text
}

func (l *lexer) add(k kind, text string, line int) {
	l.tokens = append(l.tokens, token{kind: k, text: text, line: line, column: l.column})
}

func (l *lexer) next() {
	c, line := l.src[l.pos], l.line
	if l.pos == 0 || l.src[l.pos-1] == '\n' {
		l.begin = l.pos
	}
	l.column = l.pos - l.begin
	switch {
	case c == '\n':
		l.line++
		l.pos++
	case c == ' ' || c == '\t' || c == '\r':
		l.pos++
	case l.hash && c == '#' && (l.atoms || !l.has("#[")): // an attribute of PHP
		l.comment()
	case l.hash && !l.triple && l.has("=begin") && (l.pos == 0 || l.src[l.pos-1] == '\n'):
		l.skip(0, "\n=end")
	case l.slashes && l.has("//"):
		l.comment()
	case l.slashes && l.has("/*"):
		l.skip(2, "*/")
	case l.atoms && (c == ':' || c == '~' || c == '?') && l.atom():
	case l.code != "" && l.has(`#"`) && !l.hash: // Swift: what is inside is as it is
		l.add(str, l.skip(2, `"#`), line)
	case l.code != "" && l.triple && (l.has(`"""`) || l.has("'''") && l.apostrophe == 's'):
		l.inserted(l.src[l.pos : l.pos+3])
	case l.code != "" && (c == '"' || c == '\'' && l.apostrophe == 's'):
		l.inserted(l.src[l.pos : l.pos+1])
	case l.triple && l.has(`"""`):
		l.add(str, l.skip(3, `"""`), line)
	case l.triple && l.hash && l.has("'''"):
		l.add(str, l.skip(3, "'''"), line)
	case l.verbatim && (l.has(`@"`) || l.has(`$@"`) || l.has(`@$"`)):
		l.add(str, l.skip(strings.IndexByte(l.src[l.pos:], '"')+1, `"`), line)
	case c == '"':
		l.quoted('"')
	case c == '\'' && l.apostrophe == 's':
		l.quoted('\'')
	case c == '\'' && l.apostrophe == 'c':
		l.quoted('\'')
		l.tokens = l.tokens[:len(l.tokens)-1] // a character
	case c == '\'': // Rust: a character, or the name of a lifetime
		l.pos++
		if _, n := utf8.DecodeRuneInString(l.src[l.pos:]); l.has(`\`) || strings.HasPrefix(l.src[l.pos+n:], "'") {
			l.pos--
			l.quoted('\'')
			l.tokens = l.tokens[:len(l.tokens)-1]
		}
	case l.symbols && c == ':' && l.symbol():
	case l.symbols && (l.has("%w") || l.has("%i")) && l.words():
	case c == '`' && l.templates:
		l.pos++
		l.template()
	case c == '`' && l.backtick:
		l.add(str, l.skip(1, "`"), line)
	case c == '/' && l.regex && l.regexAllowed():
		l.regexp()
	case c >= '0' && c <= '9':
		start := l.pos
		for l.pos < len(l.src) && (isWord(rune(l.src[l.pos])) || l.src[l.pos] == '.') {
			l.pos++
		}
		l.add(number, strings.ReplaceAll(l.src[start:l.pos], "_", ""), line)
	default:
		r, n := utf8.DecodeRuneInString(l.src[l.pos:])
		if r == '@' && l.pos+1 < len(l.src) && l.src[l.pos+1] >= '0' && l.src[l.pos+1] <= '9' { // @2048 of Objective-C
			l.pos++
			return
		}
		if isWord(r) || r == '$' || r == '@' {
			start := l.pos
			for l.pos += n; l.pos < len(l.src); l.pos += n {
				if r, n = utf8.DecodeRuneInString(l.src[l.pos:]); !isWord(r) {
					break
				}
			}
			word := l.src[start:l.pos]
			if l.atoms && l.pos < len(l.src) && (l.src[l.pos] == '!' || l.src[l.pos] == '?') && !l.has("!=") {
				l.pos++ // a part of the name of a function: sign!
			}
			l.word(word, line)
			return
		}
		if len(l.braces) > 0 && (c == '{' || c == '}') {
			last := len(l.braces) - 1
			if c == '{' {
				l.braces[last]++
			} else if l.braces[last]--; l.braces[last] < 0 { // back in the string
				l.braces = l.braces[:last]
				l.pos++
				l.template()
				return
			}
		}
		for _, op := range []string{"::", "->", "?.", "&.", "==", "!=", "<=", ">=", "=>", ":=", "||", "??"} {
			if l.has(op) {
				l.pos += len(op)
				l.add(punct, op, line)
				return
			}
		}
		l.pos += n
		l.add(punct, string(r), line)
	}
}

// inserted reads a string that can have code inside. The code becomes tokens too, after those
// of the string.
func (l *lexer) inserted(quote string) {
	line, start := l.line, l.pos+len(quote)
	var b strings.Builder
	var code []token
	dynamic := false
	l.format = false
	for l.pos = start; l.pos < len(l.src) && !l.has(quote); {
		switch c := l.src[l.pos]; {
		case l.has(l.code) && l.depth < 20:
			dynamic = true
			from := l.pos + len(l.code)
			// The strings and the brackets inside are those of the code.
			in := &lexer{syntax: l.syntax, src: l.src, line: l.line, pos: from, begin: l.begin, depth: l.depth + 1}
			for depth := 1; in.pos < len(in.src); {
				if n := in.src[in.pos]; n == '(' || n == '{' {
					depth++
				} else if n == ')' || n == '}' {
					if depth--; depth == 0 {
						in.pos++
						break
					}
				}
				if in.next(); len(quote) == 1 && !l.lines && in.line > l.line {
					break // a mistake
				}
			}
			code = append(code, in.tokens...)
			l.pos, l.line, l.begin = in.pos, in.line, in.begin
		case c == '\n':
			if len(quote) == 1 && !l.lines {
				l.add(str, b.String(), line)
				l.tokens = append(l.tokens, code...)
				return
			}
			l.line++
			l.pos++
			b.WriteByte(c)
		case c == '\\' && l.pos+1 < len(l.src) && l.src[l.pos+1] != '\n':
			b.WriteByte(l.src[l.pos+1])
			l.pos += 2
		default:
			b.WriteByte(c)
			l.pos++
		}
	}
	l.pos = min(l.pos+len(quote), len(l.src))
	text := b.String()
	if l.inserts != nil {
		if s := l.inserts.ReplaceAllString(text, ""); s != text {
			text, dynamic = s, true
		}
	}
	l.add(str, text, line)
	l.tokens[len(l.tokens)-1].dynamic = dynamic
	l.tokens = append(l.tokens, code...)
}

// atom reads what only Elixir has: :sha256 and :"tlsv1.2", which are texts for those that take
// them, unless it is the module of a function, as in :crypto.hash; ~w(a b) and the other
// sigils; ?a, a character.
func (l *lexer) atom() bool {
	before, _ := utf8.DecodeLastRuneInString(l.src[:l.pos])
	rest := l.src[l.pos+1:]
	if rest == "" || l.pos > 0 && isWord(before) {
		return false
	}
	end := strings.IndexFunc(rest, func(r rune) bool { return !isWord(r) })
	if end < 0 {
		end = len(rest)
	}
	switch l.src[l.pos] {
	case '?':
		if rest[0] == ' ' || rest[0] == '\n' {
			return false
		}
		_, n := utf8.DecodeRuneInString(rest)
		if rest[0] == '\\' {
			n = min(2, len(rest))
		}
		l.pos += 1 + n
	case ':':
		switch {
		case rest[0] == '"':
			l.pos++
			l.inserted(`"`)
		case end == 0 || rest[0] >= '0' && rest[0] <= '9':
			return false
		case end+1 < len(rest) && rest[end] == '.' && isWord(rune(rest[end+1])):
			l.add(ident, ":"+rest[:end], l.line)
			l.pos += 1 + end
		default:
			l.add(str, rest[:end], l.line)
			l.pos += 1 + end
		}
	case '~':
		if end == 0 || end == len(rest) {
			return false
		}
		quote := rest[end : end+1]
		if q := rest[end:]; strings.HasPrefix(q, `"""`) || strings.HasPrefix(q, "'''") {
			quote = q[:3]
		}
		if i := strings.IndexByte("([{<", quote[0]); i >= 0 {
			quote = string(")]}>"[i])
		} else if !strings.Contains(`/|"'`, quote[:1]) {
			return false
		}
		line := l.line
		text := l.skip(1+end+len(quote), quote)
		if !strings.EqualFold(rest[:end], "w") {
			if strings.EqualFold(rest[:end], "s") {
				l.add(str, text, line)
				l.tokens[len(l.tokens)-1].dynamic = strings.Contains(text, l.code)
			}
			return true
		}
		l.add(punct, "[", line)
		for _, w := range strings.Fields(text) {
			l.add(str, w, line)
			l.add(punct, ",", line)
		}
		l.add(punct, "]", line)
		for l.pos < len(l.src) && isWord(rune(l.src[l.pos])) { // ~w(a b)a
			l.pos++
		}
	}
	return true
}

// symbol reads a symbol of Ruby, :RS256, which is a text for those that take it.
func (l *lexer) symbol() bool {
	if before, _ := utf8.DecodeLastRuneInString(l.src[:l.pos]); l.pos > 0 && (isWord(before) || strings.ContainsRune(`:"')]?!`, before)) {
		return false // the end of a key, or of a ::
	}
	end := l.pos + 1
	for end < len(l.src) {
		r, n := utf8.DecodeRuneInString(l.src[end:])
		if !isWord(r) {
			break
		}
		end += n
	}
	if end == l.pos+1 || l.src[l.pos+1] >= '0' && l.src[l.pos+1] <= '9' {
		return false
	}
	l.add(str, l.src[l.pos+1:end], l.line)
	l.pos = end
	return true
}

// words reads a list of texts of Ruby: %w[a b].
func (l *lexer) words() bool {
	rest := l.src[l.pos+2:]
	if rest == "" {
		return false
	}
	i := strings.IndexByte("[({<", rest[0])
	if i < 0 {
		return false
	}
	end := strings.IndexByte(rest, "])}>"[i])
	if end < 0 {
		return false
	}
	l.add(punct, "[", l.line)
	for k, line := range strings.Split(rest[1:end], "\n") {
		if k > 0 {
			l.line++
		}
		for _, w := range strings.Fields(line) {
			l.add(str, w, l.line)
			l.add(punct, ",", l.line)
		}
	}
	l.add(punct, "]", l.line)
	l.pos += 2 + end + 1
	return true
}

func (l *lexer) comment() {
	i := strings.IndexByte(l.src[l.pos:], '\n')
	if i < 0 {
		i = len(l.src) - l.pos
	}
	l.pos += i
}

func isWord(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }

// word adds an identifier, or skips the prefix of a string: f"", b"", R"".
func (l *lexer) word(w string, line int) {
	if l.pos < len(l.src) && len(w) <= 3 && (l.src[l.pos] == '"' || l.src[l.pos] == '\'' && l.apostrophe == 's') && strings.Trim(strings.ToLower(w), "fbrul8$@c") == "" {
		l.format = strings.ContainsAny(w, "fF$")
		return
	}
	l.add(ident, strings.TrimLeft(w, "$@"), line)
	l.tokens[len(l.tokens)-1].field = w[0] == '@'
}

// quoted reads a string that ends on its line.
func (l *lexer) quoted(q byte) {
	line := l.line
	var b strings.Builder
	defer func() {
		re := l.inserts
		if l.format {
			re = format
		}
		l.format = false
		if t := &l.tokens[len(l.tokens)-1]; re != nil && q == '"' || re == format {
			if s := re.ReplaceAllString(t.text, ""); s != t.text {
				t.text, t.dynamic, t.raw = s, true, t.text
			}
		}
	}()
	l.pos++
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch c {
		case '\n':
			l.add(str, b.String(), line)
			return
		case '\\':
			l.pos++
			if l.pos < len(l.src) {
				if l.src[l.pos] == '\n' {
					l.line++
				} else {
					b.WriteByte(l.src[l.pos])
				}
			}
			l.pos++
			continue
		case q:
			l.pos++
			l.add(str, b.String(), line)
			return
		}
		b.WriteByte(c)
		l.pos++
	}
	l.add(str, b.String(), line)
}

// template reads `text ${code} text`: the code inside becomes tokens too.
func (l *lexer) template() {
	line, start := l.line, l.pos
	done := func(dynamic bool) {
		l.add(str, l.src[start:l.pos], line)
		l.tokens[len(l.tokens)-1].dynamic = dynamic
	}
	for ; l.pos < len(l.src); l.pos++ {
		switch {
		case l.src[l.pos] == '\n':
			l.line++
		case l.src[l.pos] == '\\':
			if l.pos+1 < len(l.src) && l.src[l.pos+1] != '\n' {
				l.pos++
			}
		case l.src[l.pos] == '`':
			done(start > 0 && l.src[start-1] == '}')
			l.pos++
			return
		case l.has("${"):
			done(true)
			l.pos += 2
			l.braces = append(l.braces, 0)
			return
		}
	}
	done(true)
}

// regexAllowed tells whether a / begins a regular expression and is not a division.
func (l *lexer) regexAllowed() bool {
	if len(l.tokens) == 0 {
		return true
	}
	switch t := l.tokens[len(l.tokens)-1]; t.kind {
	case punct:
		return t.text != ")" && t.text != "]" && t.text != "}"
	case ident:
		return t.text == "return" || t.text == "typeof" || t.text == "case"
	}
	return false
}

func (l *lexer) regexp() {
	class := false
	for l.pos++; l.pos < len(l.src); l.pos++ {
		switch c := l.src[l.pos]; {
		case c == '\n':
			return
		case c == '\\':
			l.pos++
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			l.pos++
			return
		}
	}
	l.pos = min(l.pos, len(l.src))
}

// beforeChoice are the words of Swift that can be before a name that begins with a dot.
var beforeChoice = []string{"case", "return", "in", "where", "else", "try", "await", "is", "as"}

// names finds the dotted names. The separators become dots.
func (l *lexer) names() {
	sep := func(i int) bool {
		if i >= len(l.tokens) || l.tokens[i].kind != punct {
			return false
		}
		for _, s := range l.separators {
			if l.tokens[i].text == s {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(l.tokens); i++ {
		if l.tokens[i].kind != ident {
			continue
		}
		var parts []string
		j := i
		for {
			parts = append(parts, l.tokens[j].text)
			if l.choices && j == i && slices.Contains(beforeChoice, l.tokens[i].text) || !sep(j+1) || j+2 >= len(l.tokens) || l.tokens[j+2].kind != ident {
				break
			}
			j += 2
		}
		l.tokens[i].path, l.tokens[i].end = strings.Join(parts, "."), j+1
		if i > 0 && l.tokens[i-1].kind == punct && slices.Contains([]string{".", "?.", "->", "&."}, l.tokens[i-1].text) {
			l.tokens[i].path = "." + l.tokens[i].path // a member of the result of an expression
		}
		i = j
	}
}
