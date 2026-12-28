package versions

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
)

func digit(c byte) bool  { return '0' <= c && c <= '9' }
func letter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

var debRe = regexp.MustCompile(`^(?:(\d+):)?([0-9A-Za-z.+~:-]+)$`)

// compareDeb follows deb-version(7): epoch, upstream version and revision.
func compareDeb(a, b string) (int, error) {
	x, y := debRe.FindStringSubmatch(a), debRe.FindStringSubmatch(b)
	for v, m := range map[string][]string{a: x, b: y} {
		if m == nil {
			return 0, fmt.Errorf("%q is not a Debian version", v)
		}
	}
	if c := compareNumbers(x[1], y[1]); c != 0 {
		return c, nil
	}
	up1, rev1 := cutLast(x[2])
	up2, rev2 := cutLast(y[2])
	return cmp.Or(compareDebPart(up1, up2), compareDebPart(rev1, rev2)), nil
}

func cutLast(v string) (before, after string) {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

// compareDebPart compares by turns the text and the numbers. In the text "~" comes before the
// end, then the letters, then the rest.
func compareDebPart(a, b string) int {
	order := func(s string) int {
		switch {
		case s == "" || digit(s[0]):
			return 0
		case s[0] == '~':
			return -1
		case letter(s[0]):
			return int(s[0])
		}
		return int(s[0]) + 256
	}
	for a != "" || b != "" {
		for a != "" && !digit(a[0]) || b != "" && !digit(b[0]) {
			if c := cmp.Compare(order(a), order(b)); c != 0 {
				return c
			}
			a, b = a[1:], b[1:] // equal, so neither is at its end
		}
		var n, m string
		n, a = cutNumber(a)
		m, b = cutNumber(b)
		if c := compareNumbers(n, m); c != 0 {
			return c
		}
	}
	return 0
}

func cutNumber(s string) (number, rest string) {
	i := 0
	for i < len(s) && digit(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

var (
	apkRe     = regexp.MustCompile(`^(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)(?:~[0-9a-f]+)?(?:-r(\d+))?$`)
	apkSuffix = regexp.MustCompile(`_([a-z]+)(\d*)`)
	// The first four come before the version without a suffix.
	apkRank = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}
)

// compareApk follows apk-package(5).
func compareApk(a, b string) (int, error) {
	x, y := apkRe.FindStringSubmatch(a), apkRe.FindStringSubmatch(b)
	for v, m := range map[string][]string{a: x, b: y} {
		if m == nil {
			return 0, fmt.Errorf("%q is not an Alpine version", v)
		}
	}
	n, m := strings.Split(x[1], "."), strings.Split(y[1], ".")
	for i := range min(len(n), len(m)) {
		c := compareNumbers(n[i], m[i])
		if i > 0 && (len(n[i]) > 1 && n[i][0] == '0' || len(m[i]) > 1 && m[i][0] == '0') {
			c = strings.Compare(n[i], m[i]) // like the digits after a decimal point
		}
		if c != 0 {
			return c, nil
		}
	}
	if c := cmp.Or(cmp.Compare(len(n), len(m)), strings.Compare(x[2], y[2])); c != 0 {
		return c, nil
	}
	s, t := apkSuffix.FindAllStringSubmatch(x[3], -1), apkSuffix.FindAllStringSubmatch(y[3], -1)
	for i := range max(len(s), len(t)) {
		p, q := []string{"", "", ""}, []string{"", "", ""}
		if i < len(s) {
			p = s[i]
		}
		if i < len(t) {
			q = t[i]
		}
		if c := cmp.Or(cmp.Compare(apkRank[p[1]], apkRank[q[1]]), compareNumbers(p[2], q[2])); c != 0 {
			return c, nil
		}
	}
	return compareNumbers(x[4], y[4]), nil
}

var rpmRe = regexp.MustCompile(`^(?:(\d+):)?([^\s:-]+)(?:-([^\s:-]+))?$`)

// compareRPM compares [epoch:]version[-release]. Without a release, any is the same.
func compareRPM(a, b string) (int, error) {
	x, y := rpmRe.FindStringSubmatch(a), rpmRe.FindStringSubmatch(b)
	for v, m := range map[string][]string{a: x, b: y} {
		if m == nil {
			return 0, fmt.Errorf("%q is not an RPM version", v)
		}
	}
	c := cmp.Or(compareNumbers(x[1], y[1]), compareRPMPart(x[2], y[2]))
	if c == 0 && x[3] != "" && y[3] != "" {
		c = compareRPMPart(x[3], y[3])
	}
	return c, nil
}

// compareRPMPart is rpmvercmp: pieces of digits or letters, whatever separates them. "~" comes
// before the end, "^" after it but before anything else.
func compareRPMPart(a, b string) int {
	separator := func(r rune) bool { return r > 127 || !digit(byte(r)) && !letter(byte(r)) && r != '~' && r != '^' }
	for a != "" || b != "" {
		a, b = strings.TrimLeftFunc(a, separator), strings.TrimLeftFunc(b, separator)
		p, q := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if p != q {
			if p {
				return -1
			}
			return 1
		}
		if p {
			a, b = a[1:], b[1:]
			continue
		}
		p, q = strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		switch {
		case p && q:
			a, b = a[1:], b[1:]
			continue
		case p && b == "" || q && a != "":
			return 1
		case p || q:
			return -1
		}
		if a == "" || b == "" {
			break
		}
		if digit(a[0]) != digit(b[0]) { // a number is newer than letters
			if digit(a[0]) {
				return 1
			}
			return -1
		}
		var n, m string
		if digit(a[0]) {
			n, a = cutNumber(a)
			m, b = cutNumber(b)
			if c := compareNumbers(n, m); c != 0 {
				return c
			}
			continue
		}
		n, a = cutLetters(a)
		m, b = cutLetters(b)
		if c := strings.Compare(n, m); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

func cutLetters(s string) (letters, rest string) {
	i := 0
	for i < len(s) && letter(s[i]) {
		i++
	}
	return s[:i], s[i:]
}
