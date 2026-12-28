package versions

import (
	"errors"
	"testing"
)

func TestConstraint(t *testing.T) {
	for _, c := range []struct {
		ecosystem, constraint, version string
		want                           bool
	}{
		{"maven", "2.14.1", "2.14.1", true},
		{"maven", "2.14", "2.14.0", true},
		{"maven", "2.14", "2.14.1", false},
		{"maven", "2.14.*", "2.14.1", true},
		{"maven", "2.14.*", "2.14", true},
		{"maven", "2.14.*", "2.140", false},
		{"maven", "<2.15.0", "2.9.1", true},
		{"maven", "<2.15.0", "2.15.0", false},
		{"maven", "<=2.15.0", "2.15.0", true},
		{"maven", ">2.15.0", "2.15.0", false},
		{"maven", ">=2.0, <2.15", "2.14.1", true},
		{"maven", ">=2.0,<2.15", "1.2.17", false},
		{"maven", "= 2.0", "2.0", true},
		{"golang", "0.1.0", "v0.1.0", true},
		{"golang", "0.1.*", "v0.1.7", true},
		{"unknown", "1", "1", true}, // the same text needs no rules
	} {
		k, err := ParseConstraint(c.constraint)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := k.Match(c.ecosystem, c.version); got != c.want || err != nil {
			t.Errorf("%s %s in %q: %v, %v", c.ecosystem, c.version, c.constraint, got, err)
		}
	}
	k, _ := ParseConstraint("<2")
	for _, c := range [][2]string{{"npm", "latest"}, {"npm", ""}, {"unknown", "1"}} {
		if ok, err := k.Match(c[0], c[1]); ok || err == nil {
			t.Errorf("%v compared", c)
		}
	}
	for _, s := range []string{"", "<", "1,", "~1", "^1", "1||2", "=>1", "*", "1.*.2", "<1.*", "1 2", "<>1"} {
		if _, err := ParseConstraint(s); !errors.Is(err, ErrConstraint) {
			t.Errorf("%q accepted", s)
		}
	}
}
