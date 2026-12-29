package authn

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/ldap"
	"github.com/joeg-ita/chark/internal/ldap/ldaptest"
	"github.com/joeg-ita/chark/internal/store"
)

func setupLDAP(t *testing.T, create bool) (*fixture, *ldaptest.Directory) {
	f, srv := setup(t), ldaptest.New(t)
	d, err := ldap.New(ldap.Config{URL: "ldap://" + srv.Addr, BindDN: ldaptest.BindDN, BindPassword: ldaptest.BindPassword,
		UserBase: ldaptest.PeopleBase, UserFilter: "(uid={username})", UsernameAttribute: "uid", IDAttribute: "entryUUID",
		GroupBase: ldaptest.GroupsBase, GroupFilter: "(member={dn})", GroupName: "cn", CreateUsers: create})
	if err != nil {
		t.Fatal(err)
	}
	f.ldap = d
	return f, srv
}

func TestLoginLDAP(t *testing.T) {
	f, srv := setupLDAP(t, false)
	pr := f.project("web")
	ada, err := f.store.CreateUser(ctx, store.User{Username: "ada", Login: store.LoginLDAP, CreatedAt: f.clock})
	if err != nil {
		t.Fatal(err)
	}
	f.user("root", authz.SystemAdmin)
	f.user("local", "")
	srv.Person("ada", "1", "directory", "Dev", "bad\nname")
	srv.Person("root", "2", "directory", "Dev")
	srv.Person("eve", "3", "directory", "Dev")
	dev, err := ParseGroup("ldap: DEV")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(f.store.SetGroupMember(ctx, pr.ID, dev, authz.Scanner), f.store.SetGroupRole(ctx, dev, authz.Auditor)); err != nil {
		t.Fatal(err)
	}

	token, name, _, err := f.Login(ctx, " ADA", "directory", addr)
	if err != nil || name != "ada" {
		t.Fatalf("%q, %v", name, err)
	}
	p := f.accepted(token)
	if p.ID != ada.ID || p.Global != "" || !slices.Equal(p.ByGroup, []authz.GlobalRole{authz.Auditor}) || p.Projects[pr.ID] != authz.Scanner {
		t.Errorf("principal = %+v", p)
	}
	if e := f.lastEvent(); e.Action != ActionLogin || e.ActorName != "ada" || e.Outcome != store.OutcomeSuccess {
		t.Errorf("audit: %+v", e)
	}
	if err := f.ChangePassword(ctx, p, "directory", "another long password", addr); !errors.Is(err, ErrNoPassword) {
		t.Errorf("change of password: %v", err)
	}
	if _, _, _, err := f.Login(ctx, "ada", "wrong", "a1"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("wrong password: %v", err)
	}
	if _, _, _, err := f.Login(ctx, "ada", "", "a1"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("no password: %v", err)
	}

	// Who has a password here never goes to the directory, not even with the same name there.
	before := len(srv.Binds())
	if _, _, _, err := f.Login(ctx, "root", "directory", "a2"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("the directory gave the administrator's account: %v", err)
	}
	if _, _, _, err := f.Login(ctx, "local", password, "a2"); err != nil {
		t.Error(err)
	}
	if len(srv.Binds()) != before {
		t.Error("a password of this server was sent to the directory")
	}
	if _, _, _, err := f.Login(ctx, "eve", "directory", "a3"); err == nil || !strings.Contains(err.Error(), `"eve"`) {
		t.Errorf("not a user: %v", err)
	}
	if e := f.lastEvent(); e.Outcome != store.OutcomeFailure {
		t.Errorf("audit: %+v", e)
	}
	// A user of the identity provider is not one of the directory.
	if _, err := f.store.CreateUser(ctx, store.User{Username: "eve", Login: store.LoginOIDC, CreatedAt: f.clock}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.Login(ctx, "eve", "directory", "a3"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("a user of the provider: %v", err)
	}

	srv.SetDown(true)
	if _, _, _, err := f.Login(ctx, "ada", "directory", "a4"); !errors.Is(err, ldap.ErrUnavailable) {
		t.Errorf("down: %v", err)
	}
	if _, _, _, err := f.Login(ctx, "root", password, "a4"); err != nil {
		t.Errorf("an administrator, with the directory down: %v", err)
	}
	if strings.Contains(f.log.String(), ldaptest.BindPassword) {
		t.Error("a password is in the log")
	}
}

func TestLoginLDAPAttempts(t *testing.T) {
	f, srv := setupLDAP(t, true)
	srv.Person("ada", "1", "directory")
	for range f.cfg.UserAttempts {
		if _, _, _, err := f.Login(ctx, "ada", "wrong", addr); !errors.Is(err, ErrUnauthenticated) {
			t.Fatal(err)
		}
	}
	n := len(srv.Binds())
	if _, _, _, err := f.Login(ctx, "ada", "directory", addr); !errors.Is(err, ErrTooManyAttempts) || len(srv.Binds()) != n {
		t.Errorf("over the limit: %v", err)
	}
	f.clock = f.clock.Add(2 * f.cfg.LoginWindow)
	if _, _, _, err := f.Login(ctx, "ada", "directory", addr); err != nil { // creates the user
		t.Error(err)
	}
	es, err := f.store.ListAudit(ctx, "", 0, 2)
	if err != nil || es[1].Action != "user.create" || es[1].Details["login"] != "ldap" {
		t.Errorf("audit: %+v, %v", es, err)
	}
}

func TestRefreshLDAP(t *testing.T) {
	f, srv := setupLDAP(t, true)
	srv.Person("ada", "1", "pw", "one")
	srv.Person("bob", "2", "pw", "one")
	tokens := map[string]string{}
	for _, n := range []string{"ada", "bob"} {
		var err error
		if tokens[n], _, _, err = f.Login(ctx, n, "pw", addr); err != nil {
			t.Fatal(err)
		}
	}
	id := f.accepted(tokens["ada"]).ID
	srv.Person("ada", "1", "pw", "two")
	srv.Remove("bob")

	srv.SetDown(true)
	if err := f.RefreshLDAP(ctx); !errors.Is(err, ldap.ErrUnavailable) {
		t.Error(err)
	}
	f.accepted(tokens["bob"]) // nothing changes while nobody knows
	srv.SetDown(false)
	if err := f.RefreshLDAP(ctx); err != nil {
		t.Fatal(err)
	}
	f.accepted(tokens["ada"])
	if gs, err := f.store.Groups(ctx, id); err != nil || !slices.Equal(gs, []string{"two"}) {
		t.Errorf("groups: %q, %v", gs, err)
	}
	f.rejected(tokens["bob"], "gone from the directory")
	if e := f.lastEvent(); e.Action != ActionSessionEnd || e.Details["username"] != "bob" || e.ActorKind != "system" {
		t.Errorf("audit: %+v", e)
	}
	f.ldap = nil
	if err := f.RefreshLDAP(ctx); err != nil || f.HasLDAP() {
		t.Error(err)
	}
}

func TestParseGroup(t *testing.T) {
	for in, want := range map[string]store.Group{"oidc:Dev": {Source: "oidc", Name: "Dev"}, "ldap:Dev": {Source: "ldap", Name: "dev"}, "ldap:cn=a,dc=b": {Source: "ldap", Name: "cn=a,dc=b"}, "oidc:a:b": {Source: "oidc", Name: "a:b"}} {
		if g, err := ParseGroup(in); err != nil || g != want {
			t.Errorf("%q: %+v, %v", in, g, err)
		}
	}
	for _, in := range []string{"", "dev", "ldap:", "password:x", "ldap:a\x00", "oidc:" + strings.Repeat("x", 501), "oidc:\xff"} {
		if _, err := ParseGroup(in); !errors.Is(err, ErrGroup) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestOIDCGroups(t *testing.T) {
	f, idp := setupOIDC(t, true)
	cfg := f.oidc.Config()
	cfg.GroupsClaim = "groups"
	f.oidc = newOIDC(cfg)
	if err := f.store.SetGroupRole(ctx, store.Group{Source: "oidc", Name: "Admins"}, authz.SystemAdmin); err != nil {
		t.Fatal(err)
	}
	idp.As("1", "ada")
	idp.Claims["groups"] = []string{"Admins"}
	token, _, err := f.oidcLogin(idp)
	if err != nil {
		t.Fatal(err)
	}
	if p := f.accepted(token); !p.Has(authz.SystemAdmin) || p.Global != "" {
		t.Errorf("%+v", p)
	}
	idp.As("1", "ada") // without the claim
	if token, _, err = f.oidcLogin(idp); err != nil || f.accepted(token).Has(authz.SystemAdmin) {
		t.Errorf("the role remained: %v", err)
	}
	if !strings.Contains(f.log.String(), "did not say the groups") {
		t.Error("no warning")
	}
}
