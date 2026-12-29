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
