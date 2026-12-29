package postgres_test

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
)

func TestGroups(t *testing.T) {
	s := open(t)
	web, api := addProject(t, s, "web"), addProject(t, s, "api")
	ada := must[store.User](t)(s.CreateUser(ctx, store.User{Username: "ada", Login: store.LoginLDAP, GlobalRole: authz.UserAdmin, CreatedAt: now}))
	eve := must[store.User](t)(s.CreateUser(ctx, store.User{Username: "eve", Login: store.LoginOIDC, CreatedAt: now}))
	dev, ops := store.Group{Source: store.LoginLDAP, Name: "dev"}, store.Group{Source: store.LoginLDAP, Name: "ops"}
	ok(t, s.SetGroups(ctx, ada.ID, store.LoginLDAP, []string{"ops", "dev", "dev"}))
	ok(t, s.SetGroups(ctx, eve.ID, store.LoginOIDC, []string{"dev"})) // of another source: another group
	is(t, "groups of another source", s.SetGroups(ctx, eve.ID, store.LoginLDAP, []string{"dev"}), store.ErrNotFound)

	ok(t, s.SetMember(ctx, web.ID, ada.ID, authz.Scanner))
	ok(t, s.SetGroupMember(ctx, web.ID, dev, authz.Viewer))
	ok(t, s.SetGroupMember(ctx, web.ID, ops, authz.Scanner))
	ok(t, s.SetGroupMember(ctx, web.ID, ops, authz.ProjectAdmin)) // replaces
	ok(t, s.SetGroupMember(ctx, api.ID, dev, authz.Viewer))
	ok(t, s.SetGroupRole(ctx, dev, authz.Auditor))
	ok(t, s.SetGroupRole(ctx, dev, authz.SecurityAdmin))
	ok(t, s.SetGroupRole(ctx, ops, authz.Auditor))
	is(t, "unknown role", s.SetGroupRole(ctx, dev, "root"), store.ErrInvalid)
	is(t, "unknown source", s.SetGroupRole(ctx, store.Group{Source: "password", Name: "x"}, authz.Auditor), store.ErrInvalid)
	is(t, "no name", s.SetGroupMember(ctx, web.ID, store.Group{Source: "ldap"}, authz.Viewer), store.ErrInvalid)
	is(t, "unknown project", s.SetGroupMember(ctx, noID, dev, authz.Viewer), store.ErrNotFound)

	want := store.Roles{ByGroup: []authz.GlobalRole{authz.Auditor, authz.SecurityAdmin}, Projects: map[string]authz.ProjectRole{web.ID: authz.ProjectAdmin, api.ID: authz.Viewer}}
	if got := must[store.Roles](t)(s.Roles(ctx, ada.ID)); !reflect.DeepEqual(got, want) {
		t.Errorf("roles: %+v", got)
	}
	if got := must[store.Roles](t)(s.Roles(ctx, eve.ID)); len(got.ByGroup)+len(got.Projects) != 0 {
		t.Errorf("roles of the group of another source: %+v", got)
	}
	if got := must[[]string](t)(s.Groups(ctx, ada.ID)); !slices.Equal(got, []string{"dev", "ops"}) {
		t.Errorf("groups: %q", got)
	}
	if got := must[[]store.GroupRole](t)(s.ListGroupRoles(ctx)); !slices.Equal(got, []store.GroupRole{{Group: dev, Role: authz.SecurityAdmin, Users: 1}, {Group: ops, Role: authz.Auditor, Users: 1}}) {
		t.Errorf("group roles: %+v", got)
	}
	if got := must[[]store.GroupMember](t)(s.ListGroupMembers(ctx, web.ID)); !slices.Equal(got, []store.GroupMember{{Group: dev, Role: authz.Viewer, Users: 1}, {Group: ops, Role: authz.ProjectAdmin, Users: 1}}) {
		t.Errorf("group members: %+v", got)
	}

	// Who has a role only by a group is protected as who has their own.
	must[store.User](t)(s.UpdateUser(ctx, ada.ID, store.UserUpdate{GlobalRole: ptr(authz.GlobalRole(""))}, now))
	_, err := s.UpdateUser(ctx, ada.ID, store.UserUpdate{PasswordHash: ptr("stolen"), OnlyWithoutRole: true}, now)
	is(t, "a role by a group", err, store.ErrProtected)
	// With a password the groups are gone.
	must[store.User](t)(s.UpdateUser(ctx, ada.ID, store.UserUpdate{PasswordHash: ptr("x")}, now))
	if got := must[store.Roles](t)(s.Roles(ctx, ada.ID)); len(got.ByGroup) != 0 || got.Projects[web.ID] != authz.Scanner || len(got.Projects) != 1 {
		t.Errorf("after the password: %+v", got)
	}

	ok(t, s.RemoveGroupRole(ctx, dev))
	is(t, "removed twice", s.RemoveGroupRole(ctx, dev), store.ErrNotFound)
	ok(t, s.RemoveGroupMember(ctx, web.ID, dev))
	is(t, "removed twice from a project", s.RemoveGroupMember(ctx, web.ID, dev), store.ErrNotFound)
}

func TestSessionsOfTheDirectory(t *testing.T) {
	s := open(t)
	add := func(name string, login store.Login) store.User {
		t.Helper()
		u, _, err := s.IdentityUser(ctx, store.Identity{Login: login, Issuer: "x", Subject: "id-" + name}, name, true, now)
		ok(t, err)
		ok(t, s.CreateSession(ctx, store.Session{TokenHash: append(make([]byte, 29), (name + "...")[:3]...), CreatedAt: now, ExpiresAt: now.Add(time.Hour)}, u))
		return u
	}
	ada := add("ada", store.LoginLDAP)
	add("bob", store.LoginOIDC)
	if got := must[[]store.Known](t)(s.WithSessions(ctx, store.LoginLDAP, now)); !slices.Equal(got, []store.Known{{UserID: ada.ID, Username: "ada", Subject: "id-ada"}}) {
		t.Errorf("%+v", got)
	}
	if got := must[[]store.Known](t)(s.WithSessions(ctx, store.LoginLDAP, now.Add(time.Hour))); len(got) != 0 {
		t.Errorf("expired: %+v", got)
	}
	ok(t, s.SetGroups(ctx, ada.ID, store.LoginLDAP, []string{"dev"}))
	ok(t, s.EndSessions(ctx, ada.ID))
	if len(must[[]store.Known](t)(s.WithSessions(ctx, store.LoginLDAP, now))) != 0 || len(must[[]string](t)(s.Groups(ctx, ada.ID))) != 0 {
		t.Error("the sessions did not end")
	}
}

func TestGlobalPoliciesAndExceptions(t *testing.T) {
	s := open(t)
	web, api := addProject(t, s, "web"), addProject(t, s, "api")
	ada := addUser(t, s, "ada", "")
	x := must[store.Target](t)(s.CreateTarget(ctx, store.Target{ProjectID: web.ID, Slug: "x", Name: "X", CreatedAt: now}))
	for _, p := range []store.Policy{{Name: "rule", Rego: "a"}, {Name: "rule", Rego: "b", CreatedBy: ada.ID}, {ProjectID: web.ID, Name: "rule", Rego: "c"}, {ProjectID: api.ID, Name: "rule", Rego: "d"}} {
		p.UpdatedAt = now
		ok(t, s.SetPolicy(ctx, p))
	}
	if got := must[[]store.Policy](t)(s.ListPolicies(ctx, "")); len(got) != 1 || got[0].Rego != "b" || got[0].ProjectID != "" || got[0].CreatedByName != "ada" {
		t.Errorf("of the server: %+v", got)
	}
	add := func(p store.Project, global bool, target string, days int) store.Exception {
		t.Helper()
		return must[store.Exception](t)(s.CreateException(ctx, store.Exception{ProjectID: p.ID, TargetID: target, Policy: "rule", Global: global, Message: "m", Reason: "r",
			CreatedBy: ada.ID, CreatedAt: now, ExpiresAt: now.AddDate(0, 0, days)}))
	}
	own, global, other := add(web, false, x.ID, 1), add(web, true, "", 2), add(api, false, "", 1)
	if own.Target != "x" || own.CreatedByName != "ada" || global.Target != "" {
		t.Errorf("%+v, %+v", own, global)
	}
	left := func(p store.Project, want ...string) {
		t.Helper()
		var ids []string
		for _, e := range must[[]store.Exception](t)(s.ListExceptions(ctx, p.ID)) {
			ids = append(ids, e.ID)
		}
		if !slices.Equal(ids, want) {
			t.Errorf("exceptions of %s: %q, want %q", p.Slug, ids, want)
		}
	}
	left(web, global.ID, own.ID)
	_, err := s.CreateException(ctx, store.Exception{ProjectID: web.ID, Policy: "rule", Message: "m", CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	is(t, "without a reason", err, store.ErrInvalid)
	_, err = s.DeleteException(ctx, api.ID, own.ID)
	is(t, "of another project", err, store.ErrNotFound)
	ok(t, s.DeletePolicy(ctx, web.ID, "rule"))
	left(web, global.ID)
	left(api, other.ID)
	ok(t, s.DeletePolicy(ctx, "", "rule"))
	is(t, "deleted twice", s.DeletePolicy(ctx, "", "rule"), store.ErrNotFound)
	left(web)
	gone := add(web, false, x.ID, 1)
	ok(t, s.DeleteTarget(ctx, web.ID, "x"))
	left(web)
	_, err = s.DeleteException(ctx, web.ID, gone.ID)
	is(t, "with its target", err, store.ErrNotFound)
}
