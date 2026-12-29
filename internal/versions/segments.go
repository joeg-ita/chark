package versions

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

// compareNumbers compares two numbers of any length, written in digits.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func isNumber(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

// at returns an element, or what stands for the missing ones.
func at(s []string, i int, missing string) string {
	if i < len(s) {
		return s[i]
	}
	return missing
}

// compareDotted compares lists of numbers. The missing ones are 0.
func compareDotted(a, b []string) int {
	for i := range max(len(a), len(b)) {
		if c := compareNumbers(at(a, i, "0"), at(b, i, "0")); c != 0 {
			return c
		}
	}
	return 0
}

// compareCargo follows Semantic Versioning, that always has three numbers.
func compareCargo(a, b string) (int, error) {
	for _, v := range []string{a, b} {
		if !semver.IsValid("v"+v) || strings.Count(strings.FieldsFunc(v, func(r rune) bool { return r == '-' || r == '+' })[0], ".") != 2 {
			return 0, fmt.Errorf("%q is not a semantic version", v)
		}
	}
	return semver.Compare("v"+a, "v"+b), nil
}

// comparePub follows Dart: Semantic Versioning, but 1.0.0+2 comes after 1.0.0+1.
func comparePub(a, b string) (int, error) {
	c, err := compareCargo(a, b)
	if err != nil || c != 0 {
		return c, err
	}
	_, x, _ := strings.Cut(a, "+")
	_, y, _ := strings.Cut(b, "+")
	if x == "" || y == "" {
		return strings.Compare(x, y), nil
	}
	return semver.Compare("v0.0.0-"+x, "v0.0.0-"+y), nil // the parts are compared as those of a preview
}

var nugetRe = regexp.MustCompile(`^v?(\d+(?:\.\d+){0,3})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$`)

// compareNuGet follows NuGet: Semantic Versioning with one to four numbers, and labels that
// do not depend on the case.
func compareNuGet(a, b string) (int, error) {
	x, y := nugetRe.FindStringSubmatch(a), nugetRe.FindStringSubmatch(b)
	for v, m := range map[string][]string{a: x, b: y} {
		if m == nil {
			return 0, fmt.Errorf("%q is not a NuGet version", v)
		}
	}
	if c := compareDotted(strings.Split(x[1], "."), strings.Split(y[1], ".")); c != 0 {
		return c, nil
	}
	switch {
	case x[2] == y[2]:
		return 0, nil
	case x[2] == "":
		return 1, nil
	case y[2] == "":
		return -1, nil
	}
	return slices.CompareFunc(strings.Split(strings.ToUpper(x[2]), "."), strings.Split(strings.ToUpper(y[2]), "."), func(p, q string) int {
		switch n, m := isNumber(p), isNumber(q); {
		case n && m:
			return compareNumbers(p, q)
		case n:
			return -1
		case m:
			return 1
		}
		return strings.Compare(p, q)
	}), nil
}

var (
	composerRe    = regexp.MustCompile(`(?i)^v?((?:\d+|x|\*)(?:\.(?:\d+|x|\*))*)(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*))?([.-]?dev)?(?:\+.*)?$`)
	composerRanks = map[string]int{"alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "": 4, "stable": 4, "patch": 5, "pl": 5, "p": 5}
	digits        = regexp.MustCompile(`\d+`)
)

// compareComposer follows Composer: dev, alpha, beta, RC, stable, patch. Branches with a name
// (dev-main) have no order.
func compareComposer(a, b string) (int, error) {
	x, y := composerRe.FindStringSubmatch(a), composerRe.FindStringSubmatch(b)
	for v, m := range map[string][]string{a: x, b: y} {
		if m == nil {
			return 0, fmt.Errorf("%q is not a Composer version", v)
		}
	}
	numbers := func(s string) []string {
		p := strings.Split(strings.ToLower(s), ".")
		for i := range p {
			if p[i] == "x" || p[i] == "*" { // a branch: after its releases
				p = append(p[:i:i], "9999999", "9999999", "9999999", "9999999")[:max(4, i+1)]
				break
			}
		}
		return p
	}
	if c := compareDotted(numbers(x[1]), numbers(y[1])); c != 0 {
		return c, nil
	}
	rank := func(m []string) int {
		if m[2] == "" && m[4] != "" {
			return 0
		}
		return composerRanks[strings.ToLower(m[2])]
	}
	stable := func(m []string) int { // 1.0-beta1-dev comes before 1.0-beta1
		if m[4] != "" {
			return 0
		}
		return 1
	}
	return cmp.Or(cmp.Compare(rank(x), rank(y)),
		slices.CompareFunc(digits.FindAllString(x[3], -1), digits.FindAllString(y[3], -1), compareNumbers),
		cmp.Compare(stable(x), stable(y))), nil
}

var (
	gemRe      = regexp.MustCompile(`^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	gemSegment = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)
)

// compareGem follows Gem::Version: a segment with letters makes a prerelease, wherever it is.
func compareGem(a, b string) (int, error) {
	parse := func(v string) ([]string, error) {
		if !gemRe.MatchString(v) {
			return nil, fmt.Errorf("%q is not a RubyGems version", v)
		}
		all := gemSegment.FindAllString(strings.ReplaceAll(v, "-", ".pre."), -1)
		// The zeros at the end do not count, neither those before the first letters.
		first := slices.IndexFunc(all, func(s string) bool { return !isNumber(s) })
		if first < 0 {
			first = len(all)
		}
		trim := func(s []string) []string {
			for len(s) > 0 && strings.Trim(s[len(s)-1], "0") == "" {
				s = s[:len(s)-1]
			}
			return s
		}
		return slices.Concat(trim(all[:first:first]), trim(all[first:])), nil
	}
	x, err := parse(a)
	if err != nil {
		return 0, err
	}
	y, err := parse(b)
	if err != nil {
		return 0, err
	}
	for i := range max(len(x), len(y)) {
		p, q := at(x, i, "0"), at(y, i, "0")
		c := 0
		switch n, m := isNumber(p), isNumber(q); {
		case n && m:
			c = compareNumbers(p, q)
		case n:
			c = 1
		case m:
			c = -1
		default:
			c = strings.Compare(p, q)
		}
		if c != 0 {
			return c, nil
		}
	}
	return 0, nil
}

var (
	nativeRe = regexp.MustCompile(`^v?(\d+(?:[._]\d+)*)(.*)$`)
	dateRe   = regexp.MustCompile(`^(?:19|20)\d\d(?:-(?:0[1-9]|1[0-2])-(?:[0-2]\d|3[01])|(?:0[1-9]|1[0-2])(?:[0-2]\d|3[01]))(?:\D|$)`)
	partRe   = regexp.MustCompile(`\d+|[a-z]+`)
)

// compareNative is for C and C++, where every project numbers as it likes: the numbers first,
// then a known prerelease comes before and anything else (1.1.1w, 7.1.1-15) after. A project
// that went from dates to numbers has no order between the two.
func compareNative(a, b string) (int, error) {
	x, y := nativeRe.FindStringSubmatch(a), nativeRe.FindStringSubmatch(b)
	for v, m := range map[string][]string{a: x, b: y} {
		if m == nil {
			return 0, fmt.Errorf("%q does not start with a number", v)
		}
	}
	if dateRe.MatchString(a) != dateRe.MatchString(b) {
		return 0, fmt.Errorf("%q and %q: one is a date", a, b)
	}
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '_' })
	}
	rest := func(m []string) (rank int, parts []string) {
		s := strings.ToLower(strings.TrimLeft(m[2], ".-_"))
		switch {
		case s == "" || s[0] == '+':
			rank = 1
		case slices.ContainsFunc([]string{"alpha", "beta", "rc", "pre", "dev"}, func(p string) bool { return strings.HasPrefix(s, p) }):
			rank = 0
		default:
			rank = 2
		}
		return rank, partRe.FindAllString(s, -1)
	}
	p, xs := rest(x)
	q, ys := rest(y)
	return cmp.Or(compareDotted(split(x[1]), split(y[1])), cmp.Compare(p, q), slices.CompareFunc(xs, ys, func(a, b string) int {
		if isNumber(a) && isNumber(b) {
			return compareNumbers(a, b)
		}
		return strings.Compare(a, b)
	})), nil
}
