package versions

import (
	"cmp"
	"slices"
	"strings"
)

// token is a part of a Maven version with the separator before it. The rules are those of
// "Version Order Specification" in the POM reference.
type token struct {
	sep   byte // '.' or '-'
	value string
	num   bool
}

func (t token) null() bool {
	switch t.value {
	case "", "final", "ga", "release":
		return true
	}
	return t.num && t.value == "0"
}

func parseMaven(v string) []token {
	var out []token
	v = strings.ToLower(v)
	sep, start := byte('-'), 0
	add := func(end int) {
		s := v[start:end]
		num := s == "" || isDigit(s[0])
		if num {
			if s = strings.TrimLeft(s, "0"); s == "" {
				s = "0"
			}
		}
		out = append(out, token{sep, s, num})
	}
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '.' || c == '-' || c == '_':
			add(i)
			if sep = c; c == '_' {
				sep = '-'
			}
			start = i + 1
		case i > start && isDigit(c) != isDigit(v[i-1]): // a transition counts as a hyphen
			add(i)
			sep, start = '-', i
		}
	}
	add(len(v))
	for i := range out { // the short forms only before a number
		if i+1 < len(out) && out[i+1].num && out[i+1].sep == '-' {
			if long, ok := map[string]string{"a": "alpha", "b": "beta", "m": "milestone"}[out[i].value]; ok {
				out[i].value = long
			}
		}
		if out[i].value == "cr" {
			out[i].value = "rc"
		}
	}
	// The null tokens are removed from the end and before each hyphen.
	for i := len(out) - 1; i > 0; i-- {
		if out[i].null() && (i+1 == len(out) || out[i+1].sep == '-') {
			out = slices.Delete(out, i, i+1)
		}
	}
	return out
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

var qualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

func qualifier(s string) (int, string) {
	switch s {
	case "final", "ga", "release":
		s = ""
	}
	if i := slices.Index(qualifiers, s); i >= 0 {
		return i, ""
	}
	return len(qualifiers), s
}

func (t token) rank() int {
	switch {
	case !t.num:
		return 0
	case t.sep == '-':
		return 1
	}
	return 2
}

func (t token) compare(u token) int {
	if c := cmp.Compare(t.rank(), u.rank()); c != 0 {
		return c
	}
	if t.num {
		return compareDigits(t.value, u.value)
	}
	i, s := qualifier(t.value)
	j, r := qualifier(u.value)
	return cmp.Or(cmp.Compare(i, j), strings.Compare(s, r))
}

// compareDigits compares numbers of any length, without leading zeros.
func compareDigits(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func compareMaven(a, b string) int {
	x, y := parseMaven(a), parseMaven(b)
	for i := range max(len(x), len(y)) {
		var t, u token
		switch {
		case i >= len(x):
			u = y[i]
			t = padding(u)
		case i >= len(y):
			t = x[i]
			u = padding(t)
		default:
			t, u = x[i], y[i]
		}
		if c := t.compare(u); c != 0 {
			return c
		}
	}
	return 0
}

// padding is the null token to compare with t.
func padding(t token) token {
	if t.num {
		return token{t.sep, "0", true}
	}
	return token{t.sep, "", false}
}
