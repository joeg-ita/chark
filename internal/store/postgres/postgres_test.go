package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/store/postgres"
)

var (
	ctx = context.Background()
	now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
)

const noID = "00000000-0000-0000-0000-000000000000"

func open(t *testing.T) *postgres.Store {
	t.Helper()
	t.Parallel()
	return pgtest.Store(t)
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func is(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: %v, want %v", what, err, want)
	}
}

func addUser(t *testing.T, s store.Store, name string, role authz.GlobalRole) store.User {
	t.Helper()
	return must[store.User](t)(s.CreateUser(ctx, store.User{Username: name, PasswordHash: "h-" + name, GlobalRole: role, CreatedAt: now}))
}

func addProject(t *testing.T, s store.Store, slug string) store.Project {
	t.Helper()
	return must[store.Project](t)(s.CreateProject(ctx, store.Project{Slug: slug, Name: "Project " + slug, CreatedAt: now}))
}

func ptr[T any](v T) *T { return &v }

func TestUsers(t *testing.T) {
	s := open(t)
	ada := addUser(t, s, "ada", authz.SystemAdmin)
	addUser(t, s, "bob@example.com", "")
	addUser(t, s, "c-3", "")
	if ada.ID == "" || !ada.CreatedAt.Equal(now) || ada.DisabledAt != nil || ada.GlobalRole != authz.SystemAdmin {
		t.Errorf("created = %+v", ada)
	}
	byID, byName := must[store.User](t)(s.User(ctx, ada.ID)), must[store.User](t)(s.UserByName(ctx, "ada"))
	if byID.PasswordHash != "h-ada" || byName.ID != ada.ID {
		t.Errorf("read back %+v, %+v", byID, byName)
	}
	_, err := s.CreateUser(ctx, store.User{Username: "ada", PasswordHash: "x", CreatedAt: now})
	is(t, "duplicate", err, store.ErrConflict)
	for _, name := range []string{"", "Ada", "-x", "a b", strings.Repeat("x", 101)} {
		_, err := s.CreateUser(ctx, store.User{Username: name, PasswordHash: "x", CreatedAt: now})
		is(t, "username "+name, err, store.ErrInvalid)
	}
	_, err = s.CreateUser(ctx, store.User{Username: "x", PasswordHash: "x", GlobalRole: "root", CreatedAt: now})
	is(t, "unknown role", err, store.ErrInvalid)
	for _, id := range []string{noID, "not-a-uuid", ""} {
		_, err := s.User(ctx, id)
		is(t, "user "+id, err, store.ErrNotFound)
	}
	_, err = s.UserByName(ctx, "nobody")
	is(t, "unknown name", err, store.ErrNotFound)

	var names []string
	for after := ""; ; {
		page := must[[]store.User](t)(s.ListUsers(ctx, store.Page{After: after, Limit: 2}))
		if len(page) == 0 {
			break
		}
		for _, u := range page {
			names = append(names, u.Username)
		}
		after = names[len(names)-1]
	}
	if !slices.Equal(names, []string{"ada", "bob@example.com", "c-3"}) {
		t.Errorf("pages = %v", names)
	}
}

func TestUpdateUser(t *testing.T) {
	s := open(t)
	addUser(t, s, "root", authz.SystemAdmin)
	u := addUser(t, s, "ada", "")
	update := func(up store.UserUpdate, at time.Time) store.User {
		t.Helper()
		return must[store.User](t)(s.UpdateUser(ctx, u.ID, up, at))
	}
	if got := update(store.UserUpdate{}, now); got.PasswordHash != "h-ada" || got.DisabledAt != nil {
		t.Errorf("empty update changed %+v", got)
	}
	update(store.UserUpdate{Disabled: ptr(true)}, now)
	if got := update(store.UserUpdate{Disabled: ptr(true)}, now.Add(time.Hour)); !got.DisabledAt.Equal(now) {
		t.Errorf("date of the first deactivation lost: %v", got.DisabledAt)
	}
	got := update(store.UserUpdate{Disabled: ptr(false), PasswordHash: ptr("new"), GlobalRole: ptr(authz.Auditor)}, now)
	if got.DisabledAt != nil || got.PasswordHash != "new" || got.GlobalRole != authz.Auditor {
		t.Errorf("updated = %+v", got)
	}
	_, err := s.UpdateUser(ctx, u.ID, store.UserUpdate{PasswordHash: ptr("stolen"), OnlyWithoutRole: true}, now)
	is(t, "protected user", err, store.ErrProtected)
	if got := must[store.User](t)(s.User(ctx, u.ID)); got.PasswordHash != "new" {
		t.Error("the refused update was applied")
	}
	if got := update(store.UserUpdate{GlobalRole: ptr(authz.GlobalRole(""))}, now); got.GlobalRole != "" {
		t.Errorf("role not removed: %+v", got)
	}
	_, err = s.UpdateUser(ctx, noID, store.UserUpdate{}, now)
	is(t, "unknown user", err, store.ErrNotFound)
	_, err = s.UpdateUser(ctx, u.ID, store.UserUpdate{GlobalRole: ptr(authz.GlobalRole("root"))}, now)
	is(t, "unknown role", err, store.ErrInvalid)
}

func TestLastSystemAdmin(t *testing.T) {
	s := open(t)
	a := addUser(t, s, "a", authz.SystemAdmin)
	b := addUser(t, s, "b", authz.SystemAdmin)
	demote := store.UserUpdate{GlobalRole: ptr(authz.UserAdmin)}
	disable := store.UserUpdate{Disabled: ptr(true)}
	must[store.User](t)(s.UpdateUser(ctx, b.ID, disable, now))
	for what, up := range map[string]store.UserUpdate{"demote": demote, "disable": disable} {
		_, err := s.UpdateUser(ctx, a.ID, up, now)
		is(t, what, err, store.ErrLastAdmin) // b is disabled and does not count
	}
	must[store.User](t)(s.UpdateUser(ctx, b.ID, store.UserUpdate{Disabled: ptr(false)}, now))
	must[store.User](t)(s.UpdateUser(ctx, a.ID, demote, now))
}

// Two administrators removing each other at the same time: one must remain.
func TestLastSystemAdminConcurrent(t *testing.T) {
	s := open(t)
	for i := range 10 {
		n := string(rune('a' + i))
		var ids []string
		for _, u := range must[[]store.User](t)(s.ListUsers(ctx, store.Page{})) {
			if u.GlobalRole == authz.SystemAdmin {
				ids = append(ids, u.ID)
			}
		}
		for len(ids) < 2 {
			ids = append(ids, addUser(t, s, n+string(rune('0'+len(ids))), authz.SystemAdmin).ID)
		}
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for j, id := range ids {
			wg.Go(func() {
				_, errs[j] = s.UpdateUser(ctx, id, store.UserUpdate{GlobalRole: ptr(authz.GlobalRole(""))}, now)
			})
		}
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) || !errors.Is(errors.Join(errs...), store.ErrLastAdmin) {
			t.Fatalf("round %d: %v", i, errs)
		}
	}
}

func TestProjects(t *testing.T) {
	s := open(t)
	web, api := addProject(t, s, "web"), addProject(t, s, "api")
	if string(web.Settings) != "{}" || web.ArchivedAt != nil || web.Authz().Archived {
		t.Errorf("created = %+v", web)
	}
	_, err := s.CreateProject(ctx, store.Project{Slug: "web", Name: "x", CreatedAt: now})
	is(t, "duplicate", err, store.ErrConflict)
	for _, p := range []store.Project{{Slug: "Web", Name: "x"}, {Slug: "../x", Name: "x"}, {Slug: "ok"}, {Slug: "ok", Name: "x", Settings: json.RawMessage(`[]`)}} {
		p.CreatedAt = now
		_, err := s.CreateProject(ctx, p)
		is(t, "project "+p.Slug, err, store.ErrInvalid)
	}

	got := must[store.Project](t)(s.UpdateProject(ctx, web.ID, store.ProjectUpdate{Name: ptr("Web"), Settings: json.RawMessage(`{"a": 1}`)}, now))
	if got.Name != "Web" || string(got.Settings) != `{"a": 1}` {
		t.Errorf("updated = %+v", got)
	}
	must[store.Project](t)(s.UpdateProject(ctx, web.ID, store.ProjectUpdate{Archived: ptr(true)}, now))
	got = must[store.Project](t)(s.UpdateProject(ctx, web.ID, store.ProjectUpdate{Archived: ptr(true)}, now.Add(time.Hour)))
	if got.ArchivedAt == nil || !got.ArchivedAt.Equal(now) || got.Name != "Web" || string(got.Settings) != `{"a": 1}` {
		t.Errorf("archived = %+v", got)
	}
	if got = must[store.Project](t)(s.ProjectBySlug(ctx, "web")); !got.Authz().Archived || got.Authz().ID != web.ID || must[store.Project](t)(s.Project(ctx, web.ID)).Slug != "web" {
		t.Errorf("read back = %+v", got)
	}
	if got = must[store.Project](t)(s.UpdateProject(ctx, web.ID, store.ProjectUpdate{Archived: ptr(false)}, now)); got.ArchivedAt != nil {
		t.Errorf("unarchived = %+v", got)
	}

	slugs := func(all bool, id string, page store.Page) string {
		t.Helper()
		var out []string
		for _, p := range must[[]store.Project](t)(s.ListProjects(ctx, all, []string{id}, page)) {
			out = append(out, p.Slug)
		}
		return strings.Join(out, ",")
	}
	if a, m, p, n := slugs(true, "", store.Page{}), slugs(false, web.ID, store.Page{}), slugs(true, "", store.Page{After: "api", Limit: 1}), slugs(false, noID, store.Page{}); a != "api,web" || m != "web" || p != "web" || n != "" {
		t.Errorf("lists: %q %q %q %q", a, m, p, n)
	}

	ok(t, s.DeleteProject(ctx, api.ID))
	is(t, "deleted twice", s.DeleteProject(ctx, api.ID), store.ErrNotFound)
	_, err = s.ProjectBySlug(ctx, "api")
	is(t, "deleted project", err, store.ErrNotFound)
	_, err = s.UpdateProject(ctx, api.ID, store.ProjectUpdate{}, now)
	is(t, "update of a deleted project", err, store.ErrNotFound)
}

func TestMembers(t *testing.T) {
	s := open(t)
	p, u, v := addProject(t, s, "web"), addUser(t, s, "zoe", ""), addUser(t, s, "ada", "")
	ok(t, s.SetMember(ctx, p.ID, u.ID, authz.Viewer))
	ok(t, s.SetMember(ctx, p.ID, u.ID, authz.ProjectAdmin)) // replaces the role
	ok(t, s.SetMember(ctx, p.ID, v.ID, authz.Scanner))
	want := []store.Member{{UserID: v.ID, Username: "ada", Role: authz.Scanner}, {UserID: u.ID, Username: "zoe", Role: authz.ProjectAdmin}}
	if got := must[[]store.Member](t)(s.ListMembers(ctx, p.ID)); !slices.Equal(got, want) {
		t.Errorf("members = %+v", got)
	}
	if r := must[store.Roles](t)(s.Roles(ctx, u.ID)).Projects; len(r) != 1 || r[p.ID] != authz.ProjectAdmin {
		t.Errorf("roles = %v", r)
	}
	is(t, "unknown user", s.SetMember(ctx, p.ID, noID, authz.Viewer), store.ErrNotFound)
	is(t, "unknown role", s.SetMember(ctx, p.ID, u.ID, "owner"), store.ErrInvalid)
	ok(t, s.RemoveMember(ctx, p.ID, u.ID))
	is(t, "removed twice", s.RemoveMember(ctx, p.ID, u.ID), store.ErrNotFound)
}

func TestAPIKeys(t *testing.T) {
	s := open(t)
	p, other, u := addProject(t, s, "web"), addProject(t, s, "api"), addUser(t, s, "ada", "")
	hash := make([]byte, 32)
	key := func(id string) store.APIKey {
		return store.APIKey{ID: id, ProjectID: p.ID, Name: "ci", Role: authz.Scanner, SecretHash: hash, CreatedBy: u.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	}
	ok(t, s.CreateAPIKey(ctx, key("k1")))
	is(t, "duplicate", s.CreateAPIKey(ctx, key("k1")), store.ErrConflict)
	admin := key("k9")
	admin.Role = authz.ProjectAdmin
	is(t, "administrative key", s.CreateAPIKey(ctx, admin), store.ErrInvalid)

	ok(t, s.TouchAPIKey(ctx, "k1", now))
	ok(t, s.TouchAPIKey(ctx, "k1", now.Add(30*time.Second)))
	if k := must[store.APIKey](t)(s.APIKey(ctx, "k1")); !k.LastUsedAt.Equal(now) || k.CreatedBy != u.ID || k.CreatedByName != "ada" || !k.Active(now) || k.Active(k.ExpiresAt) {
		t.Errorf("key = %+v", k)
	}
	ok(t, s.TouchAPIKey(ctx, "k1", now.Add(2*time.Minute)))
	if k := must[store.APIKey](t)(s.APIKey(ctx, "k1")); !k.LastUsedAt.Equal(now.Add(2 * time.Minute)) {
		t.Errorf("last use = %v", k.LastUsedAt)
	}

	// A key is reachable only through its own project.
	is(t, "revoked from another project", s.RevokeAPIKey(ctx, other.ID, "k1", now), store.ErrNotFound)
	_, err := s.RotateAPIKey(ctx, other.ID, "k1", key("k2"), now, now)
	is(t, "rotated from another project", err, store.ErrNotFound)

	// A long grace period does not extend the old key.
	next := key("k2")
	next.Name, next.Role = "ignored", authz.Viewer
	got := must[store.APIKey](t)(s.RotateAPIKey(ctx, p.ID, "k1", next, now.Add(24*time.Hour), now))
	if got.Name != "ci" || got.Role != authz.Scanner {
		t.Errorf("rotated = %+v", got)
	}
	if k := must[store.APIKey](t)(s.APIKey(ctx, "k1")); !k.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("old key expires at %v", k.ExpiresAt)
	}
	// A failed rotation leaves the old key alone.
	_, err = s.RotateAPIKey(ctx, p.ID, "k1", key("k2"), now, now)
	is(t, "rotation to an existing ID", err, store.ErrConflict)
	if k := must[store.APIKey](t)(s.APIKey(ctx, "k1")); !k.Active(now) {
		t.Error("old key revoked by a failed rotation")
	}

	ok(t, s.RevokeAPIKey(ctx, p.ID, "k1", now))
	ok(t, s.RevokeAPIKey(ctx, p.ID, "k1", now.Add(time.Hour)))
	keys := must[[]store.APIKey](t)(s.ListAPIKeys(ctx, p.ID))
	if len(keys) != 2 || keys[0].ID != "k1" || !keys[0].RevokedAt.Equal(now) || keys[0].Active(now) || keys[1].RevokedAt != nil {
		t.Errorf("keys = %+v", keys)
	}
	ok(t, s.DeleteProject(ctx, p.ID))
	_, err = s.APIKey(ctx, "k2")
	is(t, "key of a deleted project", err, store.ErrNotFound)
}

func TestSessions(t *testing.T) {
	s := open(t)
	u := addUser(t, s, "ada", "")
	hash := func(b byte) []byte { return append(make([]byte, 31), b) }
	old := u
	old.PasswordHash = "old hash"
	elsewhere := u
	elsewhere.Login = store.LoginLDAP
	session := func(b byte) store.Session {
		return store.Session{TokenHash: hash(b), UserID: u.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	}
	ok(t, s.CreateSession(ctx, session(1), u))
	is(t, "password changed meanwhile", s.CreateSession(ctx, session(2), old), store.ErrNotFound)
	is(t, "login changed meanwhile", s.CreateSession(ctx, session(2), elsewhere), store.ErrNotFound)
	if got := must[store.User](t)(s.SessionUser(ctx, hash(1), now)); got.ID != u.ID {
		t.Errorf("user = %+v", got)
	}
	_, err := s.SessionUser(ctx, hash(1), now.Add(time.Hour))
	is(t, "expired", err, store.ErrNotFound)
	_, err = s.SessionUser(ctx, hash(9), now)
	is(t, "unknown", err, store.ErrNotFound)

	for what, up := range map[string]store.UserUpdate{"password": {PasswordHash: ptr("h-ada")}, "disabled": {Disabled: ptr(true)}} {
		must[store.User](t)(s.UpdateUser(ctx, u.ID, store.UserUpdate{Disabled: ptr(false)}, now))
		_ = s.DeleteSession(ctx, hash(3))
		ok(t, s.CreateSession(ctx, session(3), u))
		must[store.User](t)(s.UpdateUser(ctx, u.ID, up, now))
		is(t, "session after "+what, s.DeleteSession(ctx, hash(3)), store.ErrNotFound)
	}
	must[store.User](t)(s.UpdateUser(ctx, u.ID, store.UserUpdate{Disabled: ptr(true)}, now))
	is(t, "session of a disabled user", s.CreateSession(ctx, session(4), u), store.ErrNotFound)
}

func TestLoginAttemptsAndCleanup(t *testing.T) {
	s := open(t)
	count := func(key string, at time.Time, want int) {
		t.Helper()
		if n := must[int](t)(s.CountLogin(ctx, key, time.Minute, at)); n != want {
			t.Errorf("%s: %d attempts, want %d", key, n, want)
		}
	}
	count("u", now, 1)
	count("u", now.Add(59*time.Second), 2)
	count("u", now.Add(time.Minute), 1) // a new window
	count("a", now, 1)
	count("a", now, 2)
	ok(t, s.LoginSucceeded(ctx, "u", "a"))
	count("u", now, 1)
	count("a", now, 2) // only the successful attempt was taken back
	ok(t, s.Cleanup(ctx, time.Minute, now.Add(time.Minute)))
	count("a", now, 1)
}

func TestAudit(t *testing.T) {
	url := pgtest.URL(t)
	s := must[*postgres.Store](t)(postgres.Open(ctx, url, 2))
	defer s.Close()
	must[int](t)(s.Migrate(ctx))
	for i, project := range []string{"p1", "p2", "p1"} {
		ok(t, s.AppendAudit(ctx, store.AuditEvent{At: now, ActorKind: "user", ActorName: "ada", Action: "a" + string(rune('0'+i)),
			ProjectID: project, Outcome: store.OutcomeSuccess, Details: map[string]string{"k": "v"}}))
	}
	is(t, "unknown outcome", s.AppendAudit(ctx, store.AuditEvent{At: now, Outcome: "maybe"}), store.ErrInvalid)
	list := func(project string, before int64, limit int) (string, int64) {
		t.Helper()
		var out []string
		var last int64
		for _, e := range must[[]store.AuditEvent](t)(s.ListAudit(ctx, project, before, limit)) {
			out, last = append(out, e.Action), e.ID
			if e.Details["k"] != "v" || !e.At.Equal(now) {
				t.Errorf("event = %+v", e)
			}
		}
		return strings.Join(out, ","), last
	}
	first, last := list("", 0, 2)
	rest, _ := list("", last, 2)
	only, _ := list("p1", 0, 0)
	if first != "a2,a1" || rest != "a0" || only != "a2,a0" {
		t.Errorf("lists: %q %q %q", first, rest, only)
	}
	conn := must[*pgx.Conn](t)(pgx.Connect(ctx, url))
	defer conn.Close(ctx)
	for _, sql := range []string{`UPDATE audit_events SET action = 'x'`, `DELETE FROM audit_events`, `TRUNCATE audit_events`} {
		if _, err := conn.Exec(ctx, sql); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: %v", sql, err)
		}
	}
}

func TestTxRollsBack(t *testing.T) {
	s := open(t)
	u := addUser(t, s, "ada", "")
	boom := errors.New("boom")
	err := s.Tx(ctx, func(tx store.Store) error {
		addUser(t, tx, "bob", "")
		must[store.User](t)(tx.UpdateUser(ctx, u.ID, store.UserUpdate{Disabled: ptr(true)}, now)) // nested transaction
		return boom
	})
	is(t, "error of the function", err, boom)
	_, err = s.UserByName(ctx, "bob")
	is(t, "user created in the transaction", err, store.ErrNotFound)
	if got := must[store.User](t)(s.User(ctx, u.ID)); got.DisabledAt != nil {
		t.Error("nested change not rolled back")
	}
	ok(t, s.Tx(ctx, func(tx store.Store) error { addUser(t, tx, "bob", ""); return nil }))
	must[store.User](t)(s.UserByName(ctx, "bob"))
}

func TestOpenErrorsHideThePassword(t *testing.T) {
	for _, url := range []string{"postgres://u:s3cret@127.0.0.1:1/db?connect_timeout=2", "postgres://u:s3cret@host:bad/db", "postgres://u:s3cret@127.0.0.1/db?sslmode=wrong"} {
		s, err := postgres.Open(ctx, url, 1)
		if err == nil {
			s.Close()
			t.Fatalf("%s opened", url)
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("password in the error: %v", err)
		}
	}
	s := open(t)
	ok(t, s.Ping(ctx))
}
