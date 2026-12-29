package server

import (
	"testing"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/ldap/ldaptest"
	"github.com/joeg-ita/chark/pkg/api"
)

func TestGroups(t *testing.T) {
	f := setup(t)
	f.project("web")
	f.user("root", authz.SystemAdmin)
	f.user("help", authz.UserAdmin)
	root := f.login("root")
	srv := ldaptest.New(t)
	srv.Person("ada", "1", "directory", "Team A/B, x")
	srv.Person("boss", "2", "directory", "Admins")
	saved := nowhere
	saved.URL, saved.BindDN, saved.BindPassword = "ldap://"+srv.Addr, ldaptest.BindDN, ldaptest.BindPassword
	saved.UserBase, saved.UsernameAttribute, saved.IDAttribute = ldaptest.PeopleBase, "uid", "entryUUID"
	saved.GroupBase, saved.GroupName, saved.CreateUsers = ldaptest.GroupsBase, "cn", true
	f.srv = newServerWith(t, f.store, &f.log, oidcNone, saved)

	const group = "/ldap:Team%20A%2FB%2C%20x"
	in := call[api.LoginResponse](f, "", "POST", "/api/v1/auth/login", `{"username":"ADA","password":"directory"}`, 200)
	if in.Username != "ada" {
		t.Errorf("%+v", in)
	}
	f.refused(in.Token, "GET", "/api/v1/projects/web", "", 404, "not_found")
	if g := call[api.GroupMember](f, root, "PUT", "/api/v1/projects/web/groups"+group, `{"role":"scanner"}`, 200); g.Group != "ldap:team a/b, x" || g.Users != 1 {
		t.Errorf("%+v", g)
	}
	if g := call[api.GroupRole](f, root, "PUT", "/api/v1/groups"+group, `{"role":"security-admin"}`, 200); g.Users != 1 || g.Role != "security-admin" {
		t.Errorf("%+v", g)
	}
	// It counts from the next request.
	me := call[api.Me](f, in.Token, "GET", "/api/v1/me", "", 200)
	if len(me.Groups) != 1 || len(me.GroupRoles) != 1 || me.GroupRoles[0] != "security-admin" || len(me.Projects) != 1 || me.Projects[0].Role != "scanner" || me.GlobalRole != "" {
		t.Errorf("%+v", me)
	}
	if l := call[api.ProjectList](f, in.Token, "GET", "/api/v1/projects", "", 200); len(l.Items) != 1 {
		t.Errorf("%+v", l)
	}
	call[none](f, root, "DELETE", "/api/v1/groups"+group, "", 204)
	f.refused(root, "DELETE", "/api/v1/groups"+group, "", 404, "not_found")
	call[none](f, root, "DELETE", "/api/v1/projects/web/groups"+group, "", 204)
	f.refused(in.Token, "GET", "/api/v1/projects/web", "", 404, "not_found")

	// Who is an administrator by a group cannot be taken over by a user-admin.
	call[api.GroupRole](f, root, "PUT", "/api/v1/groups/ldap:admins", `{"role":"system-admin"}`, 200)
	boss := call[api.LoginResponse](f, "", "POST", "/api/v1/auth/login", `{"username":"boss","password":"directory"}`, 200)
	help := f.login("help")
	f.refused(help, "PUT", "/api/v1/users/boss/password", `{"password":"`+password+`"}`, 403, "forbidden")
	call[api.UserList](f, boss.Token, "GET", "/api/v1/users", "", 200)

	for _, path := range []string{"/api/v1/groups/", "/api/v1/projects/web/groups/"} {
		f.refused(root, "PUT", path+"admins", `{"role":"viewer"}`, 400, "invalid_request")
		f.refused(root, "PUT", path+"ldap:x", `{"role":"owner"}`, 400, "invalid_request")
		f.refused(root, "PUT", path+"ldap:x", `[]`, 400, "invalid_request")
		f.refused(root, "DELETE", path+"password:x", "", 400, "invalid_request")
	}

	if u := call[api.User](f, root, "POST", "/api/v1/users", `{"username":"new","ldap":true}`, 201); u.Login != "ldap" {
		t.Errorf("%+v", u)
	}
	f.refused(root, "POST", "/api/v1/users", `{"username":"eve","ldap":true,"oidc":true}`, 400, "invalid_request")
	f.refused(root, "POST", "/api/v1/users", `{"username":"eve","ldap":true,"password":"`+password+`"}`, 400, "invalid_request")
	if u := call[api.User](f, root, "PUT", "/api/v1/users/help/ldap", "", 200); u.Login != "ldap" {
		t.Errorf("%+v", u)
	}
	f.refused(help, "GET", "/api/v1/me", "", 401, "unauthenticated")
	srv.SetDown(true)
	f.refused("", "POST", "/api/v1/auth/login", `{"username":"ada","password":"directory"}`, 503, "identity_provider_unavailable")

	none := nowhere
	none.URL = ""
	f.srv = newServerWith(t, f.store, &f.log, oidcNone, none)
	f.refused(root, "POST", "/api/v1/users", `{"username":"eve","ldap":true}`, 409, "not_configured")
	f.refused(root, "PUT", "/api/v1/users/help/ldap", "", 409, "not_configured")
}
