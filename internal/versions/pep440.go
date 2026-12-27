package versions

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
)

var pep440 = regexp.MustCompile(`^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(alpha|a|beta|b|preview|pre|c|rc)[-_.]?(\d*))?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d*))?` +
	`(?:[-_.]?(dev)[-_.]?(\d*))?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$`)

// python is a parsed version. The numbers stay strings: they have no limit.
type python struct {
	epoch   string
	release []string
	phase   int // of the pre-release: see phases
	pre     string
	post    string // "" if it is not one
	dev     string // "" if it is not one
	local   []string
}

// Order of what follows the release: 1.0.dev1 < 1.0a1 < 1.0b1 < 1.0rc1 < 1.0 < 1.0.post1.
var phases = map[string]int{"a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3}

const (
	phaseDev   = 0 // a development release of the final one
	phaseFinal = 4
)

func number(s string) string {
	if s = strings.TrimLeft(s, "0"); s == "" {
		return "0"
	}
	return s
}

func parsePEP440(v string) (python, error) {
	m := pep440.FindStringSubmatch(strings.ToLower(v))
	if m == nil {
		return python{}, fmt.Errorf("%q is not a Python version", v)
	}
	p := python{epoch: number(m[1]), phase: phaseFinal}
	for r := range strings.SplitSeq(m[2], ".") {
		p.release = append(p.release, number(r))
	}
	if m[3] != "" {
		p.phase, p.pre = phases[m[3]], number(m[4])
	}
	if m[5] != "" || m[6] != "" {
		p.post = number(m[5] + m[7])
	}
	if m[8] != "" {
		p.dev = number(m[9])
		if m[3] == "" && p.post == "" {
			p.phase = phaseDev
		}
	}
	if m[10] != "" {
		p.local = strings.FieldsFunc(m[10], func(r rune) bool { return strings.ContainsRune("-_.", r) })
	}
	return p, nil
}

func comparePEP440(a, b string) (int, error) {
	x, err := parsePEP440(a)
	if err != nil {
		return 0, err
	}
	y, err := parsePEP440(b)
	if err != nil {
		return 0, err
	}
	if c := compareDigits(x.epoch, y.epoch); c != 0 {
		return c, nil
	}
	for i := range max(len(x.release), len(y.release)) {
		n, m := "0", "0"
		if i < len(x.release) {
			n = x.release[i]
		}
		if i < len(y.release) {
			m = y.release[i]
		}
		if c := compareDigits(n, m); c != 0 {
			return c, nil
		}
	}
	return cmp.Or(
		cmp.Compare(x.phase, y.phase),
		compareDigits(x.pre, y.pre),
		compareDigits(x.post, y.post), // "" is shorter: without post comes first
		compareDev(x.dev, y.dev),
		compareLocal(x, y),
	), nil
}

// compareDev: a development release comes before the one without.
func compareDev(a, b string) int {
	if (a == "") != (b == "") {
		if a == "" {
			return 1
		}
		return -1
	}
	return compareDigits(a, b)
}

func compareLocal(x, y python) int {
	for i := range min(len(x.local), len(y.local)) {
		a, b := x.local[i], y.local[i]
		na, nb := strings.Trim(a, "0123456789") == "", strings.Trim(b, "0123456789") == ""
		c := 0
		switch {
		case na && nb:
			c = compareDigits(number(a), number(b))
		case na:
			c = 1
		case nb:
			c = -1
		default:
			c = strings.Compare(a, b)
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(x.local), len(y.local))
}
