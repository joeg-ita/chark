package sourcecode

import (
	"slices"
	"strings"

	"github.com/joeg-ita/chark/internal/srclang"
)

// constant is a value given to a name.
type constant struct {
	at     int // the token of the name
	values []token
	// member is set for a part of an object, that other functions see too: this.alg = "x".
	member bool
}

// region is a function: its parameters and its body.
type region struct {
	span
	params span
}

// functionWords begin a function in the languages where a call can be followed by a block.
var functionWords = map[string][]string{srclang.Go: {"func"}, srclang.Rust: {"fn"}, srclang.Kotlin: {"fun"}, srclang.PHP: {"function", "fn"}, srclang.Swift: {"func", "init"}}

// defs begin a function in the languages where its body has no brackets.
var defs = []string{"def", "defp", "defmacro", "defmacrop"}

// control are the words before the brackets of a condition.
var control = []string{"if", "for", "while", "switch", "catch", "match", "foreach", "using", "lock", "synchronized", "with", "elseif", "until", "unless", "when", "return"}

// functions finds the functions of the file. What is not recognized is like the code outside
// of them, whose constants count everywhere.
func (f *file) functions(language string) {
	switch language {
	case srclang.Python, srclang.Ruby, srclang.Elixir:
		for i := range f.tokens {
			if t := f.at(i); t.kind == ident && slices.Contains(defs, t.text) && f.first(i) {
				f.indented(i, language)
			}
		}
		return
	}
	words := functionWords[language]
	for i := range f.tokens {
		if !f.is(i, "(") {
			continue
		}
		end := f.closing(i)
		if words != nil {
			known := false
			for k := i - 1; k > i-12 && k >= 0 && !f.is(k, ";") && !f.is(k, "}") && !f.is(k, "{"); k-- {
				if known = slices.Contains(words, f.at(k).text) && f.at(k).kind == ident; known {
					break
				}
			}
			if !known {
				continue
			}
		} else if p := f.at(i - 1); p.kind == ident && slices.Contains(control, p.text) {
			continue
		}
		k := end
		for ; k < min(end+40, len(f.tokens)) && f.signature(k); k++ {
			if f.is(k, "(") { // the results of Go, the list of the initializers of C++
				k = f.closing(k) - 1
			}
		}
		if f.is(k, "{") {
			f.regions = append(f.regions, region{span{i, f.closing(k)}, span{i, end}})
		} else if language == srclang.JavaScript && f.is(end, ":") { // only declared, in TypeScript
			f.regions = append(f.regions, region{span{i, end}, span{i, end}})
		}
	}
}

// signature tells whether a token can be between the parameters of a function and its body.
func (f *file) signature(k int) bool {
	t := f.at(k)
	return t.kind == ident || t.kind == punct && slices.Contains([]string{"->", "=>", ":", "::", "?", "&", "*", "<", ">", "[", "]", ",", ".", "|", "\\", "("}, t.text)
}

func (f *file) first(i int) bool {
	return i == 0 || f.at(i-1).line != f.at(i).line || f.is(i-1, "async") || f.is(i-1, "private")
}

// indented reads a function that ends where the code goes back to its column.
func (f *file) indented(i int, language string) {
	start := i
	for start > 0 && f.at(start-1).line == f.at(i).line {
		start--
	}
	column := f.at(start).column
	params := span{i, i}
	end := len(f.tokens)
	for k := i + 1; k < len(f.tokens); k++ {
		if f.is(k, "(") || f.is(k, "[") || f.is(k, "{") {
			last := f.closing(k)
			if params.to == i && f.at(k).line == f.at(i).line {
				params = span{k, last}
			}
			k = last - 1
			continue
		}
		if t := f.at(k); t.line != f.at(k-1).line && t.column <= column {
			end = k
			if language != srclang.Python {
				end++ // the word "end"
			}
			break
		}
	}
	f.regions = append(f.regions, region{span{i, end}, params})
}

// around returns the innermost function that contains a token, or -1.
func (f *file) around(i int) int {
	if len(f.regions) == 0 || i < 0 || i >= len(f.tokens) {
		return -1
	}
	if f.inner == nil {
		order := make([]int, len(f.regions))
		for k := range order {
			order[k] = k
		}
		slices.SortStableFunc(order, func(a, b int) int { // the largest first
			x, y := f.regions[a], f.regions[b]
			return (y.to - y.from) - (x.to - x.from)
		})
		f.inner = make([]int, len(f.tokens)) // plus one, so that zero is none
		for _, k := range order {
			for t := f.regions[k].from; t < min(f.regions[k].to, len(f.inner)); t++ {
				f.inner[t] = k + 1
			}
		}
	}
	return f.inner[i] - 1
}

// implicit are the languages where a function sees the fields of its object without this.
var implicit = []string{srclang.Java, srclang.Kotlin, srclang.CSharp, srclang.C, srclang.Swift, srclang.Dart}

// lookup returns the values that a name can have at a token: those given to it in the function
// that contains the token, in those around it and outside of any function. In another function
// the same name is something else, unless it is a field.
func (f *file) lookup(name string, i int) []token {
	short := name[strings.LastIndexByte(name, '.')+1:]
	all := f.constants[short]
	if len(all) == 0 {
		return nil
	}
	dotted := short != name || f.at(i).field
	inner := f.around(i)
	var near, out []token // near are those of the same function
	for _, c := range all {
		at := f.around(c.at)
		switch {
		case c.member && (dotted || slices.Contains(implicit, f.language)):
			out = append(out, c.values...)
		case c.member:
		case at < 0:
			out = append(out, c.values...)
		case f.regions[at].from <= i && i < f.regions[at].to && !dotted:
			if at == inner {
				near = append(near, c.values...)
			} else {
				out = append(out, c.values...)
			}
		}
	}
	if near != nil {
		return near
	}
	if !dotted && inner >= 0 && f.parameter(f.regions[inner].params, name) {
		return nil // who calls the function decides
	}
	return out
}

// field reports whether the name at i, that is given a value, is a part of an object.
func (f *file) field(i int) bool {
	if p := f.at(i - 1); f.at(i).field || p.kind == punct && slices.Contains([]string{".", "->", "::", "?.", "&."}, p.text) {
		return true
	}
	if f.is(i+1, ":") && f.language == srclang.JavaScript && (f.is(i-1, "{") || f.is(i-1, ",")) && f.brackets(i) == "{" {
		return true // a key of an object
	}
	if f.at(i).kind == str {
		return true
	}
	for k := i - 1; k > i-5; k-- { // a parameter that is also a field: private string $algo
		if t := f.at(k); t.kind != ident {
			break
		} else if slices.Contains([]string{"private", "protected", "public", "readonly", "fileprivate", "internal", "open"}, t.text) {
			return true
		}
	}
	return false
}

// brackets returns the bracket that contains the token at i.
func (f *file) brackets(i int) string {
	depth := 0
	for k := i - 1; k > max(0, i-400); k-- {
		if t := f.tokens[k]; t.kind == punct {
			switch t.text {
			case ")", "]", "}":
				depth++
			case "(", "[", "{":
				if depth == 0 {
					return t.text
				}
				depth--
			}
		}
	}
	return ""
}

func (f *file) parameter(s span, name string) bool {
	for k := s.from; k < s.to; k++ {
		if t := f.at(k); t.kind == ident && t.text == name && (f.is(k+1, ",") || f.is(k+1, ")") || f.is(k+1, ":")) {
			return true
		}
	}
	return false
}

// pair finds the bracket that closes each one, all at once: a file made by a compiler has many
// that contain each other.
func (f *file) pair() {
	f.pairs = make([]int, len(f.tokens))
	var open []int
	for i, t := range f.tokens {
		if t.kind != punct {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			open = append(open, i)
			f.pairs[i] = len(f.tokens)
		case ")", "]", "}":
			if n := len(open); n > 0 {
				f.pairs[open[n-1]] = i + 1
				open = open[:n-1]
			}
		}
	}
}

// closing returns the index after the bracket that closes the one at i, or the end of the file.
func (f *file) closing(i int) int {
	if i < 0 || i >= len(f.pairs) || f.pairs[i] == 0 {
		return min(i+1, len(f.tokens))
	}
	return f.pairs[i]
}

// inTable reports whether a constant of C is one of many in a list: the names that the program
// knows, not what it uses.
func (m *matcher) inTable(i int) bool {
	if m.language != srclang.C {
		return false
	}
	if m.tables == nil {
		m.tables = []span{}
		for k := range m.tokens {
			if m.is(k, "{") && m.is(k-1, "=") {
				if end := m.closing(k); end-k > 60 {
					m.tables = append(m.tables, span{k, end})
				}
			}
		}
	}
	return slices.ContainsFunc(m.tables, func(s span) bool { return s.from < i && i < s.to })
}
