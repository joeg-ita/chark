package vulndb

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestComplement(t *testing.T) {
	for _, c := range []struct {
		requirements  string
		affected, not string
	}{
		{"", "1.0 9.9", ""},
		{">= 1.2.3", "0.1 1.2.2 1.2.3.beta1", "1.2.3 2.0"},
		{"~> 5.1.6, >= 5.1.6.2;>= 5.2.2.1", "5.0 5.1.6.1 5.2.0 5.2.0.rc1 5.2.2", "5.1.6.2 5.1.7 5.2.2.1 6.0"},
		{"< 4.0.0;>= 4.2.0", "4.0.0 4.1.9", "3.9 4.2.0 5.0"},
		{"<= 1.0;> 2.0", "1.1 2.0", "0.9 1.0 2.0.1"},
		{"= 1.5;>= 2.0", "1.4 1.6 1.9", "1.5 2.0"},
		{"~> 2.3", "2.2 3.0", "2.3 2.9.1"},
	} {
		var list []string
		if c.requirements != "" {
			list = strings.Split(c.requirements, ";")
		}
		ranges, err := complement(list)
		if err != nil {
			t.Errorf("%s: %v", c.requirements, err)
			continue
		}
		a := Advisory{Ranges: ranges}
		for want, all := range map[bool]string{true: c.affected, false: c.not} {
			for _, v := range strings.Fields(all) {
				if hit, _, err := a.affects("gem", v); hit != want || err != nil {
					t.Errorf("%s: %s is %v, %v; %v", c.requirements, v, hit, err, ranges)
				}
			}
		}
	}
	for _, bad := range []string{"!= 1.0", "soon", ">= "} {
		if _, err := complement([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCommunityRecords(t *testing.T) {
	php := func(text string) (Advisory, error) {
		r, err := parseFriendsOfPHP("master/a/b/2020-01-02.yaml", []byte(text))
		var a Advisory
		if err == nil {
			err = json.Unmarshal(r[0].Data, &a)
		}
		return a, err
	}
	a, err := php("title: T\nlink: javascript:x\ncve: ~\nreference: composer://A/B\nbranches:\n  x: {time: 2020-01-02, versions: ['>1.0', '<=1.5']}\n  y: {versions: ['=2.0']}\n")
	if err != nil || a.ID != "friendsofphp:a/b/2020-01-02" || a.URL != "" || a.Published == nil || len(a.Ranges) != 2 {
		t.Errorf("%+v, %v", a, err)
	}
	for v, want := range map[string]bool{"1.0": false, "1.2": true, "1.5": true, "2.0": true, "2.1": false} {
		if hit, _, err := a.affects("composer", v); hit != want || err != nil {
			t.Errorf("%s: %v, %v", v, hit, err)
		}
	}
	for _, bad := range []string{"{", "title: x", "reference: composer://a/b\nbranches: {x: {versions: ['~>1']}}", "reference: composer://a/b\nbranches: {x: {versions: [soon]}}"} {
		if _, err := php(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if r, err := parseRubySec("x", []byte("gem: a\nplatform: jruby\n")); err != nil || r != nil {
		t.Errorf("another platform: %v, %v", r, err)
	}
	for _, bad := range []string{"{", "title: x", "gem: a\npatched_versions: ['!= 1']"} {
		if _, err := parseRubySec("x", []byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	r, err := parseRubySec("m/gems/a/OSVDB-1.yml", []byte("gem: A\nghsa: 86g5-2wh3-gc9j\ncvss_v2: 5.0\ndate: 2019-03-13\npatched_versions: ['>= 2']\n"))
	if err != nil || r[0].Key != "a" || !strings.Contains(fmt.Sprint(string(r[0].Data)), `"id":"GHSA-86g5-2wh3-gc9j"`) {
		t.Errorf("%v, %v", r, err)
	}
}
