package hex

import (
	"io"
	"regexp"
	"strings"
)

func read(r io.Reader) string {
	b, err := io.ReadAll(io.LimitReader(r, maxSize))
	if err != nil {
		return ""
	}
	return string(b)
}

var (
	comment    = regexp.MustCompile(`(?m)^\s*#.*$|\s#\s[^"\n]*$`)
	dependency = regexp.MustCompile(`\{\s*:(\w+)\s*,`)
	only       = regexp.MustCompile(`\bonly:\s*(\[[^\]]*\]|:\w+)`)
	atom       = regexp.MustCompile(`:(\w+)`)
)

// onlyDevelopment returns the packages that mix.exs asks for only outside of production, with
// what only they need. The lock file does not say it. If something of it cannot be explained by
// mix.exs, none is: a dependency of the product must not look like one that nobody ships.
func onlyDevelopment(project string, all []entry) map[string]bool {
	if strings.Contains(project, "apps_path") { // the parts of an umbrella have their own mix.exs
		return nil
	}
	project = comment.ReplaceAllString(project, "")
	locked := map[string]entry{}
	for _, e := range all {
		locked[e.app] = e
	}
	var shipped, development []string
	for _, m := range dependency.FindAllStringSubmatchIndex(project, -1) {
		name := project[m[2]:m[3]]
		if _, ok := locked[name]; !ok {
			continue
		}
		if outside(tuple(project[m[0]:])) {
			development = append(development, name)
		} else {
			shipped = append(shipped, name)
		}
	}
	reach := func(from []string) map[string]bool {
		seen := map[string]bool{}
		for len(from) > 0 {
			name := from[len(from)-1]
			from = from[:len(from)-1]
			if e, ok := locked[name]; ok && !seen[name] {
				seen[name] = true
				from = append(from, e.needs...)
			}
		}
		return seen
	}
	product, rest := reach(shipped), reach(development)
	for name, e := range locked {
		if !product[name] && !rest[name] {
			return nil
		}
		if e.source != "" && product[name] { // what it needs is not in the lock file
			return nil
		}
	}
	for name := range product {
		delete(rest, name)
	}
	return rest
}

// tuple returns the text until the bracket that closes the first one.
func tuple(s string) string {
	depth := 0
	for i, c := range s {
		switch c {
		case '{':
			depth++
		case '}':
			if depth--; depth == 0 {
				return s[:i]
			}
		}
	}
	return s
}

// outside reports whether a dependency is only for environments that are not production.
func outside(dependency string) bool {
	m := only.FindStringSubmatch(dependency)
	if m == nil {
		return false
	}
	names := atom.FindAllStringSubmatch(m[1], -1)
	for _, n := range names {
		if n[1] != "dev" && n[1] != "test" && n[1] != "docs" {
			return false
		}
	}
	return len(names) > 0
}
