package ldap

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/ldap/ldaptest"
)

func config(d *ldaptest.Directory) Config {
	return Config{URL: "ldap://" + d.Addr, BindDN: ldaptest.BindDN, BindPassword: ldaptest.BindPassword,
		UserBase: ldaptest.PeopleBase, UserFilter: "(&(objectClass=person)(uid={username}))", UsernameAttribute: "uid", IDAttribute: "entryUUID",
		GroupBase: ldaptest.GroupsBase, GroupFilter: "(member={dn})", GroupName: "cn"}
}

func open(t *testing.T, c Config) *Directory {
	t.Helper()
	d, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLogin(t *testing.T) {
	srv := ldaptest.New(t)
	srv.Person("Ada", "id-1", "pw", "Developers", "Security Team")
	srv.Person("bob", "id-2", "pw")
	d := open(t, config(srv))
	want := Person{ID: "id-1", Username: "Ada", Groups: []string{"developers", "security team"}}
	if p, err := d.Login("ada", "pw"); err != nil || !reflect.DeepEqual(p, want) {
		t.Errorf("%+v, %v", p, err)
	}
	if p, err := d.Login("bob", "pw"); err != nil || len(p.Groups) != 0 {
		t.Errorf("without groups: %+v, %v", p, err)
	}
	// A star, or another filter, must not become part of the search.
	for _, c := range [][2]string{{"ada", "wrong"}, {"ada", ""}, {"", "pw"}, {"eve", "pw"}, {"ad*", "pw"}, {"*", "pw"}, {"ada)(uid=*", "pw"}, {"ada\x00", "pw"}} {
		if p, err := d.Login(c[0], c[1]); !errors.Is(err, ErrRejected) || p.ID != "" {
			t.Errorf("%q: %+v, %v", c, p, err)
		}
	}

	c := config(srv)
	c.GroupName = DN
	if p, err := open(t, c).Login("ada", "pw"); err != nil || p.Groups[0] != "cn=developers,ou=groups,dc=example,dc=org" {
		t.Errorf("whole names: %+v, %v", p, err)
	}
	c.GroupBase = ""
	if p, err := open(t, c).Login("ada", "pw"); err != nil || p.Groups != nil {
		t.Errorf("no groups asked: %+v, %v", p, err)
	}
}

func TestTLS(t *testing.T) {
	plain, ldaps := ldaptest.New(t), ldaptest.NewTLS(t)
	for name, srv := range map[string]*ldaptest.Directory{"StartTLS": plain, "ldaps": ldaps} {
		srv.Person("ada", "1", "pw")
		c := config(srv)
		if srv == plain {
			c.StartTLS = true
		} else {
			c.URL = "ldaps://" + srv.Addr
		}
		if _, err := open(t, c).Login("ada", "pw"); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s, unknown authority: %v", name, err)
		}
		if len(srv.Binds()) != 0 {
			t.Errorf("%s: a password was sent to a server that is not trusted", name)
		}
		c.CA = srv.CA
		if _, err := open(t, c).Login("ada", "pw"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestUnavailable(t *testing.T) {
	srv := ldaptest.New(t)
	srv.Person("ada", "1", "pw")
	c := config(srv)
	for name, change := range map[string]func(*Config){
		"nobody listens":     func(c *Config) { c.URL = "ldap://127.0.0.1:1" },
		"wrong searcher":     func(c *Config) { c.BindPassword = "wrong-secret" },
		"anonymous searcher": func(c *Config) { c.BindDN = "" },
		"no identity":        func(c *Config) { c.IDAttribute = "nope" },
	} {
		bad := c
		change(&bad)
		if _, err := open(t, bad).Login("ada", "pw"); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "wrong-secret") {
			t.Errorf("%s: %v", name, err)
		}
	}
	srv.Put("uid=ada2,"+ldaptest.PeopleBase, ldaptest.Entry{Password: "pw", Attrs: map[string][]string{"uid": {"ada"}, "entryUUID": {"2"}, "objectClass": {"person"}}})
	if _, err := open(t, c).Login("ada", "pw"); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "too wide") {
		t.Errorf("two people: %v", err)
	}
	srv.SetDown(true)
	if _, err := open(t, c).Login("ada", "pw"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("down: %v", err)
	}
}

func TestLookup(t *testing.T) {
	srv := ldaptest.New(t)
	binary := string([]byte{0, '*', 0xff, 'a'}) // as objectGUID
	srv.Person("ada", binary, "pw", "one")
	srv.Person("bob", "id-2", "pw")
	d := open(t, config(srv))
	p, err := d.Login("ada", "pw")
	if err != nil || p.ID != `\00\2a\ffa` {
		t.Fatalf("%+v, %v", p, err)
	}
	srv.Remove("bob")
	srv.Person("ada", binary, "other", "two")
	got := map[string]Person{}
	var gone []string
	err = d.Lookup([]string{p.ID, "id-2", "id-2"}, func(id string, p Person, err error) error {
		if errors.Is(err, ErrGone) {
			gone = append(gone, id)
		}
		got[id] = p
		return nil
	})
	if err != nil || !slices.Equal(got[p.ID].Groups, []string{"two"}) || !slices.Equal(gone, []string{"id-2", "id-2"}) {
		t.Errorf("%+v, %v, %v", got, gone, err)
	}
	stop := errors.New("stop")
	if err := d.Lookup([]string{"x"}, func(string, Person, error) error { return stop }); err != stop {
		t.Error(err)
	}
	srv.SetDown(true)
	if err := d.Lookup([]string{p.ID}, func(string, Person, error) error { t.Error("called"); return nil }); !errors.Is(err, ErrUnavailable) {
		t.Error(err)
	}
	if err := d.Lookup(nil, nil); err != nil {
		t.Error(err)
	}
}

func TestInvalidConfig(t *testing.T) {
	good := Config{UserFilter: "(uid={username})", GroupFilter: "(member={dn})"}
	open(t, good)
	for name, c := range map[string]Config{
		"CA":           {CA: []byte("x")},
		"user filter":  {UserFilter: "(uid={username}", GroupFilter: good.GroupFilter},
		"group filter": {UserFilter: good.UserFilter, GroupFilter: "nope"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for in, want := range map[string]string{"ldaps://a.example": "a.example", "ldap://a.example:389/": "a.example", "ldap://[::1]:389": "::1", "ldap://[::1]": "::1"} {
		if got := host(in); got != want {
			t.Errorf("%s: %q", in, got)
		}
	}
}
