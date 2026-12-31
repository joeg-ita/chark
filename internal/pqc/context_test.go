package pqc

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

func say(asset, path string, change func(*Statement)) Statement {
	s := Statement{Document: "main", CryptoStatement: api.CryptoStatement{Asset: asset, Paths: []string{path}, Reason: "because", Expires: "2027-12-31"}}
	change(&s)
	return s
}

func purpose(p string) func(*Statement)  { return func(s *Statement) { s.Purpose = p } }
func lifetime(l string) func(*Statement) { return func(s *Statement) { s.Lifetime = l } }

var today = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func TestHarmless(t *testing.T) {
	s, add := scan(t)
	s.Metadata.Target.Root = "root"
	md5 := add("root", "MD5", model.Evidence{Location: "cache/a.py"})
	add("root", "MD5", model.Evidence{Location: "auth/b.py"})
	s.Normalize()
	assess := func(statements ...Statement) *model.PQC {
		return AssessWith(s, profiles(t, "bsi-tr-02102"), today, Context{Target: "shop", Statements: statements})
	}
	steps := func(p *model.PQC) string {
		var out []string
		for _, st := range p.Plan {
			out = append(out, fmt.Sprint(st.Kind, " ", st.Harmless))
		}
		return strings.Join(out, ", ")
	}
	plain := assess()
	if steps(plain) != "hash false" || plain.Context != nil || plain.Asset(md5.ID).Harmless {
		t.Fatalf("%+v", plain)
	}
	// One use is declared: the other is still to change, and comes first.
	p := assess(say("md5", "cache/**", purpose("checksum")))
	if steps(p) != "hash false, hash true" || p.Asset(md5.ID).Harmless || p.Context[0].State != model.ContextApplied || p.Context[0].Places != 1 {
		t.Errorf("%s %+v", steps(p), p.Context)
	}
	if a, b := p.Asset(md5.ID).Status, plain.Asset(md5.ID).Status; a != b || a != model.PQCDisallowed {
		t.Errorf("the verdict changed: %s, %s", a, b)
	}
	if p := assess(say("MD*", "**", purpose("identifier"))); steps(p) != "hash true" || !p.Asset(md5.ID).Harmless || p.Asset(md5.ID).Status != model.PQCDisallowed {
		t.Errorf("%s %+v", steps(p), p.Asset(md5.ID))
	}
	for name, c := range map[string]struct {
		s     Statement
		state string
	}{
		"expired":          {say("MD5", "**", func(s *Statement) { s.Purpose, s.Expires = "checksum", "2026-12-30" }), model.ContextExpired},
		"another asset":    {say("SHA-1", "**", purpose("checksum")), model.ContextUnmatched},
		"another path":     {say("MD5", "lib/**", purpose("checksum")), model.ContextUnmatched},
		"another target":   {say("MD5", "**", func(s *Statement) { s.Purpose, s.Target = "checksum", "other" }), ""},
		"part of the name": {say("MD", "**", purpose("checksum")), model.ContextUnmatched},
	} {
		p := assess(c.s)
		state := ""
		if len(p.Context) > 0 {
			state = p.Context[0].State
		}
		if steps(p) != "hash false" || p.Asset(md5.ID).Harmless || state != c.state {
			t.Errorf("%s: %s %+v", name, steps(p), p.Context)
		}
	}
	// It counts on its last day, and in the target it names.
	if p := assess(say("MD5", "**", func(s *Statement) { s.Purpose, s.Expires, s.Target = "unused", "2026-12-31", "shop" })); !p.Asset(md5.ID).Harmless {
		t.Errorf("%+v", p.Context)
	}
	// Who says that it protects something wins.
	if p := assess(say("MD5", "**", purpose("checksum")), say("MD5", "auth/**", func(s *Statement) { s.Exposure = "internet" })); p.Asset(md5.ID).Harmless || p.Plan[0].Exposure != "internet" || steps(p) != "hash false, hash true" {
		t.Errorf("%s %+v", steps(p), p.Plan)
	}
	// A key does not become harmless because someone calls it a checksum.
	rsa := add("root", "RSA-2048", model.Evidence{Location: "cache/a.py"})
	if p := assess(say("RSA", "**", purpose("checksum"))); p.Asset(rsa.ID).Harmless || p.Context[0].State != model.ContextInapplicable {
		t.Errorf("%+v", p.Context)
	}
	if p := assess(say("RSA", "**", purpose("unused"))); !p.Asset(rsa.ID).Harmless {
		t.Errorf("%+v", p.Context)
	}
}

func TestLifetime(t *testing.T) {
	s, add := scan(t)
	s.Metadata.Target.Root = "root"
	s.Component("app").Locations = []string{"app.jar"}
	kex := add("app", "ECDH", model.Evidence{Location: "app.jar!/billing/a.class"})
	sig := add("app", "ECDSA", model.Evidence{Location: "app.jar!/billing/a.class"})
	add("root", "ECDH", model.Evidence{Location: "web/a.py"})
	assess := func(statements ...Statement) *model.PQC {
		return AssessWith(s, profiles(t, "eu-pqc-roadmap"), today, Context{Statements: statements})
	}
	p := assess(say("EC*", "**", lifetime("15y")))
	if a := p.Asset(kex.ID); a.Deadline != "2035-12-31" || a.ActBy != "2020-12-31" {
		t.Errorf("%+v", a)
	}
	// A signature only has to hold until it is checked.
	if a := p.Asset(sig.ID); a.ActBy != "" {
		t.Errorf("%+v", a)
	}
	// What is late comes first, then who is exposed more.
	p = assess(say("EC*", "web/**", lifetime("15y")), say("EC*", "web/**", lifetime("6m")))
	if p.Plan[0].Component != "root" || p.Plan[0].ActBy != "2020-12-31" || p.Plan[1].ActBy != "" {
		t.Errorf("%+v", p.Plan)
	}
	for _, order := range [][2]string{{"internet", "offline"}, {"internal", "internet"}} {
		p = assess(say("ECDH", "web/**", func(s *Statement) { s.Exposure = order[0] }), say("ECDH", "app.jar!/**", func(s *Statement) { s.Exposure = order[1] }))
		i := slices.IndexFunc(p.Plan, func(st model.PQCStep) bool { return st.Kind == useKey })
		if p.Plan[i].Exposure != "internet" {
			t.Errorf("%+v", p.Plan)
		}
	}
}

// If it is not known which use is of a component, what is declared of all of them counts.
func TestUnknownPlace(t *testing.T) {
	s, add := scan(t)
	add("app", "MD5", model.Evidence{Location: "x"})
	add("app", "ECDH", model.Evidence{Location: "x"})
	p := AssessWith(s, profiles(t, "eu-pqc-roadmap", "bsi-tr-02102"), today, Context{Statements: []Statement{say("MD5", "**", purpose("test")), say("ECDH", "**", lifetime("1y"))}})
	if len(p.Plan) != 2 || p.Plan[0].ActBy == "" || !p.Plan[1].Harmless {
		t.Errorf("%+v", p.Plan)
	}
}

func TestBefore(t *testing.T) {
	for _, c := range [][3]string{{"2035-12-31", "15y", "2020-12-31"}, {"2035-12-31", "18m", "2034-06-30"}, {"2035-12-31", "10m", "2035-02-28"}, {"2032-02-29", "1y", "2031-02-28"}, {"2035-12-31", "x", ""}, {"", "1y", ""}} {
		if got := before(c[0], c[1]); got != c[2] {
			t.Errorf("%s before %s: %s, want %s", c[1], c[0], got, c[2])
		}
	}
}

func TestLike(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{{"md5", "md5", true}, {"md5", "hmac-md5", false}, {"*", "", true}, {"rsa*", "rsa-2048", true}, {"*-ecb", "aes-128-ecb", true}, {"a*b*c", "a-b-c", true}, {"a*b*c", "a-c", false},
		{"ab*ba", "aba", false}, {"sha-512/*", "sha-512/256", true}, {"[a]", "a", false}} {
		if like(c.pattern, c.name) != c.want {
			t.Errorf("%q on %q", c.pattern, c.name)
		}
	}
}

func TestCheckContext(t *testing.T) {
	ok := api.CryptoStatement{Asset: "MD5", Paths: []string{"a/**"}, Purpose: "checksum", Reason: "x", Expires: "2027-12-31"}
	if err := CheckContext(api.CryptoContext{Statements: []api.CryptoStatement{ok}}); err != nil {
		t.Error(err)
	}
	for want, change := range map[string]func(s *api.CryptoStatement){
		"asset is required":     func(s *api.CryptoStatement) { s.Asset = " " },
		"paths: from 1":         func(s *api.CryptoStatement) { s.Paths = nil },
		"invalid path":          func(s *api.CryptoStatement) { s.Paths = []string{"["} },
		"reason is required":    func(s *api.CryptoStatement) { s.Reason = "" },
		"purpose must be":       func(s *api.CryptoStatement) { s.Purpose = "fun" },
		"exposure must be":      func(s *api.CryptoStatement) { s.Purpose, s.Exposure = "", "moon" },
		"lifetime must be":      func(s *api.CryptoStatement) { s.Purpose, s.Lifetime = "", "forever" },
		"nothing is protected":  func(s *api.CryptoStatement) { s.Lifetime = "1y" },
		"purpose, lifetime or":  func(s *api.CryptoStatement) { s.Purpose = "" },
		"expires is required":   func(s *api.CryptoStatement) { s.Expires = "2027-02-30" },
		"statement 1: expires ": func(s *api.CryptoStatement) { s.Expires = "" },
	} {
		s := ok
		change(&s)
		if err := CheckContext(api.CryptoContext{Statements: []api.CryptoStatement{s}}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
	for _, n := range []int{0, maxStatements + 1} {
		if CheckContext(api.CryptoContext{Statements: slices.Repeat([]api.CryptoStatement{ok}, n)}) == nil {
			t.Errorf("%d statements", n)
		}
	}
}
