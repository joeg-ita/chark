package versions

import (
	"errors"
	"slices"
	"strings"
)

// ErrConstraint means that a constraint cannot be understood.
var ErrConstraint = errors.New(`invalid versions: expected for example 2.14.1, 2.14.*, <2.15.0 or ">=2.0, <2.15"`)

type term struct{ op, version string }

// Constraint selects some versions: all its terms must be true.
type Constraint []term

// ParseConstraint reads terms separated by commas: a version, a version with * as its last
// part, or one of < <= > >= = followed by a version.
func ParseConstraint(s string) (Constraint, error) {
	var out Constraint
	for t := range strings.SplitSeq(s, ",") {
		t = strings.TrimSpace(t)
		v := strings.TrimLeft(t, "<>=")
		op := t[:len(t)-len(v)]
		v = strings.TrimSpace(v)
		if op == "" {
			op = "="
		}
		if p, ok := strings.CutSuffix(v, ".*"); ok && op == "=" {
			op, v = "*", p
		}
		if !slices.Contains([]string{"=", "<", "<=", ">", ">=", "*"}, op) || v == "" || strings.ContainsAny(v, "*<>=~^| \t") {
			return nil, ErrConstraint
		}
		out = append(out, term{op, v})
	}
	return out, nil
}

// Match reports whether a version is selected. The error means that it cannot be compared.
func (c Constraint) Match(ecosystem, version string) (bool, error) {
	for _, t := range c {
		if t.op == "*" {
			v, p := strings.TrimPrefix(version, "v"), strings.TrimPrefix(t.version, "v")
			if v != p && !strings.HasPrefix(v, p+".") {
				return false, nil
			}
			continue
		}
		if t.op == "=" && t.version == version {
			continue
		}
		n, err := Compare(ecosystem, version, t.version)
		if err != nil {
			return false, err
		}
		if n == 0 && !strings.Contains(t.op, "=") || n < 0 && !strings.Contains(t.op, "<") || n > 0 && !strings.Contains(t.op, ">") {
			return false, nil
		}
	}
	return true, nil
}
