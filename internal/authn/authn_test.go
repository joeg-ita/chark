package authn

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/pgtest"
)

const (
	password = "correct horse battery"
	addr     = "192.0.2.1"
)

var ctx = context.Background()

type fixture struct {
	*Service
	t     *testing.T
	store store.Store
	clock time.Time
	log   bytes.Buffer
}

func setup(t *testing.T) *fixture {
	t.Helper()
	t.Parallel()
	f := &fixture{t: t, store: pgtest.Store(t), clock: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)}
	cfg := DefaultConfig()
	cfg.Password = cheap
	cfg.UserAttempts, cfg.AddrAttempts = 3, 6
	s, err := New(f.store, cfg, slog.New(slog.NewTextHandler(&f.log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return f.clock }
	f.Service = s
	return f
}

func (f *fixture) user(name string, role authz.GlobalRole) store.User {
	f.t.Helper()
	hash, err := f.HashPassword(password)
	if err != nil {
		f.t.Fatal(err)
	}
	u, err := f.store.CreateUser(ctx, store.User{Username: name, PasswordHash: hash, GlobalRole: role, CreatedAt: f.clock})
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *fixture) project(slug string) store.Project {
	f.t.Helper()
	p, err := f.store.CreateProject(ctx, store.Project{Slug: slug, Name: slug, CreatedAt: f.clock})
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fixture) login(name string) string {
	f.t.Helper()
	token, _, _, err := f.Login(ctx, name, password, addr)
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

func (f *fixture) rejected(token, why string) {
	f.t.Helper()
	if p, err := f.Authenticate(ctx, token); !errors.Is(err, ErrUnauthenticated) || p.Kind != "" {
		f.t.Errorf("%s: principal %+v, %v", why, p, err)
	}
}

func (f *fixture) accepted(token string) authz.Principal {
	f.t.Helper()
	p, err := f.Authenticate(ctx, token)
	if err != nil {
		f.t.Fatalf("token refused: %v", err)
	}
	return p
}

func TestSession(t *testing.T) {
	f := setup(t)
	u := f.user("ada", authz.Auditor)
	pr := f.project("web")
	token, _, expires, err := f.Login(ctx, "  ADA ", password, addr)
	if err != nil || !expires.Equal(f.clock.Add(12*time.Hour)) {
		t.Fatalf("login: %v, expires %v", err, expires)
	}
	if err := f.store.SetMember(ctx, pr.ID, u.ID, authz.Scanner); err != nil {
		t.Fatal(err)
	}
	p := f.accepted(token)
	if p.Kind != authz.KindUser || p.ID != u.ID || p.Name != "ada" || p.Global != authz.Auditor || p.Projects[pr.ID] != authz.Scanner {
		t.Errorf("principal = %+v", p)
	}
	f.clock = expires
	f.rejected(token, "expired session")
	f.clock = f.clock.Add(-time.Second)
	f.accepted(token)
	for range 2 { // logging out twice is not an error
		if err := f.Logout(ctx, token); err != nil {
			t.Error(err)
		}
	}
	f.rejected(token, "after logout")
	f.rejected("", "no token")
	f.rejected("Bearer x", "garbage")
	if err := f.Logout(ctx, "garbage"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("logout with garbage: %v", err)
	}
}

func TestLoginFailuresLookTheSame(t *testing.T) {
	f := setup(t)
	f.user("ada", "")
	bob := f.user("bob", "")
	yes := true
	if _, err := f.store.UpdateUser(ctx, bob.ID, store.UserUpdate{Disabled: &yes}, f.clock); err != nil {
		t.Fatal(err)
	}
	for i, c := range [][2]string{{"ada", "wrong password"}, {"nobody", password}, {"bob", password},
		{strings.Repeat("é", 80), password}, {"nul\x00", password}, {"\xff", password}} {
		token, _, _, err := f.Login(ctx, c[0], c[1], "192.0.2."+string(rune('1'+i)))
		if err != ErrUnauthenticated || token != "" {
			t.Errorf("%q: %q, %v", c[0], token, err)
		}
	}
}

func TestLoginLimits(t *testing.T) {
	f := setup(t)
	f.user("ada", "")
	f.user("bob", "")
	fail := func(name, from string, want error) {
		t.Helper()
		if _, _, _, err := f.Login(ctx, name, "wrong password", from); !errors.Is(err, want) {
			t.Errorf("%s from %s: %v, want %v", name, from, err, want)
		}
	}
	fail("ada", "a1", ErrUnauthenticated)
	fail("ada", "a2", ErrUnauthenticated)
	f.login("ada") // resets the count of the user
	for _, a := range []string{"a1", "a2", "a3"} {
		fail("ada", a, ErrUnauthenticated)
	}
	if _, _, _, err := f.Login(ctx, "ada", password, "a4"); !errors.Is(err, ErrTooManyAttempts) {
		t.Errorf("right password over the limit of the user: %v", err)
	}
	if _, _, _, err := f.Login(ctx, "bob", password, "a4"); err != nil {
		t.Errorf("another user is blocked too: %v", err)
	}
	for i := range 6 {
		fail("guess"+string(rune('a'+i)), "b1", ErrUnauthenticated)
	}
	fail("bob", "b1", ErrTooManyAttempts)
	f.clock = f.clock.Add(15 * time.Minute)
	f.login("ada")
}

// Requests sent together must not get more guesses than the limit.
func TestLoginLimitIsAtomic(t *testing.T) {
	f := setup(t)
	f.user("ada", "")
	var tried atomic.Int32
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			_, _, _, err := f.Login(ctx, "ada", "wrong password", "addr"+string(rune('a'+i)))
			switch {
			case errors.Is(err, ErrUnauthenticated):
				tried.Add(1)
			case !errors.Is(err, ErrTooManyAttempts):
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if tried.Load() != 3 {
		t.Errorf("%d passwords verified, limit 3", tried.Load())
	}
}

func TestDisabledUser(t *testing.T) {
	f := setup(t)
	u := f.user("ada", "")
	pr := f.project("web")
	session := f.login("ada")
	key, _, err := f.CreateKey(ctx, f.store, pr.ID, "ci", authz.Scanner, 0, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	for _, v := range []*bool{&yes, &no} {
		if _, err := f.store.UpdateUser(ctx, u.ID, store.UserUpdate{Disabled: v}, f.clock); err != nil {
			t.Fatal(err)
		}
		f.rejected(session, "session of a user that was disabled")
		f.accepted(key) // it belongs to the project
	}
	f.login("ada")
}

func TestChangePassword(t *testing.T) {
	f := setup(t)
	f.user("ada", "")
	one, two := f.login("ada"), f.login("ada")
	p := f.accepted(one)
	const next = "another long password"
	if err := f.ChangePassword(ctx, p, password, "short", addr); !errors.Is(err, ErrWeakPassword) {
		t.Errorf("weak password: %v", err)
	}
	if err := f.ChangePassword(ctx, p, "wrong password", next, addr); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("wrong current password: %v", err)
	}
	f.accepted(two)
	if err := f.ChangePassword(ctx, p, password, next, addr); err != nil {
		t.Fatal(err)
	}
	f.rejected(one, "session before the change")
	f.rejected(two, "other session before the change")
	if _, _, _, err := f.Login(ctx, "ada", password, addr); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("old password: %v", err)
	}
	if _, _, _, err := f.Login(ctx, "ada", next, addr); err != nil {
		t.Errorf("new password: %v", err)
	}
	if err := f.ChangePassword(ctx, authz.Principal{Kind: authz.KindAPIKey, Name: "ada"}, next, password, addr); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("with an API key: %v", err)
	}
	// Guessing the current password is limited as a login.
	for range 3 {
		_ = f.ChangePassword(ctx, p, "wrong password", next, addr)
	}
	if err := f.ChangePassword(ctx, p, next, password, addr); !errors.Is(err, ErrTooManyAttempts) {
		t.Errorf("over the limit: %v", err)
	}
}

func TestAPIKey(t *testing.T) {
	f := setup(t)
	u := f.user("ada", "")
	pr := f.project("web")
	token, k, err := f.CreateKey(ctx, f.store, pr.ID, "ci", authz.Scanner, time.Hour, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	p := f.accepted(token)
	if p.Kind != authz.KindAPIKey || p.ID != k.ID || p.Name != "ci" || p.Global != "" || len(p.Projects) != 1 || p.Projects[pr.ID] != authz.Scanner {
		t.Errorf("principal = %+v", p)
	}
	if saved, _ := f.store.APIKey(ctx, k.ID); saved.LastUsedAt == nil || !saved.LastUsedAt.Equal(f.clock) {
		t.Errorf("last use = %v", saved.LastUsedAt)
	}
	other, _, _ := newKeyToken()
	f.rejected(token[:len(keyPrefix)+16]+other[len(keyPrefix)+16:], "wrong secret")
	f.rejected(other, "unknown key")
	f.clock = f.clock.Add(time.Hour)
	f.rejected(token, "expired key")
	f.clock = f.clock.Add(-time.Minute)
	if err := f.store.RevokeAPIKey(ctx, pr.ID, k.ID, f.clock); err != nil {
		t.Fatal(err)
	}
	f.rejected(token, "revoked key")
}

func TestCreateKeyLimits(t *testing.T) {
	f := setup(t)
	pr := f.project("web")
	for _, r := range []authz.ProjectRole{authz.ProjectAdmin, "", "system-admin"} {
		if _, _, err := f.CreateKey(ctx, f.store, pr.ID, "k", r, 0, ""); !errors.Is(err, ErrInvalidRole) {
			t.Errorf("role %q: %v", r, err)
		}
	}
	for _, ttl := range []time.Duration{-1, 366 * 24 * time.Hour} {
		if _, _, err := f.CreateKey(ctx, f.store, pr.ID, "k", authz.Viewer, ttl, ""); !errors.Is(err, ErrInvalidTTL) {
			t.Errorf("ttl %v: %v", ttl, err)
		}
	}
	_, k, err := f.CreateKey(ctx, f.store, pr.ID, "k", authz.Viewer, 0, "")
	if err != nil || !k.ExpiresAt.Equal(f.clock.Add(90*24*time.Hour)) {
		t.Errorf("default expiry %v, %v", k.ExpiresAt, err)
	}
	if _, _, err := f.CreateKey(ctx, f.store, pr.ID, "", authz.Viewer, 0, ""); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("no name: %v", err)
	}
}

func TestRotateKey(t *testing.T) {
	f := setup(t)
	pr := f.project("web")
	first, k1, err := f.CreateKey(ctx, f.store, pr.ID, "ci", authz.Scanner, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	second, k2, err := f.RotateKey(ctx, f.store, pr.ID, k1.ID, time.Hour, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if p := f.accepted(second); p.Name != "ci" || p.Projects[pr.ID] != authz.Scanner || p.ID == k1.ID {
		t.Errorf("new key = %+v", p)
	}
	f.accepted(first)
	f.clock = f.clock.Add(time.Hour)
	f.rejected(first, "old key after the grace period")
	third, _, err := f.RotateKey(ctx, f.store, pr.ID, k2.ID, 0, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	f.rejected(second, "old key without a grace period")
	f.accepted(third)
	if _, _, err := f.RotateKey(ctx, f.store, pr.ID, k2.ID, 0, 0, ""); !errors.Is(err, store.ErrInactive) {
		t.Errorf("rotating a revoked key: %v", err)
	}
	for _, d := range [][2]time.Duration{{-1, 0}, {366 * 24 * time.Hour, 0}, {0, -1}} {
		if _, _, err := f.RotateKey(ctx, f.store, pr.ID, k2.ID, d[0], d[1], ""); !errors.Is(err, ErrInvalidTTL) {
			t.Errorf("grace %v, ttl %v: %v", d[0], d[1], err)
		}
	}
}

func TestAuditHasNoSecrets(t *testing.T) {
	f := setup(t)
	f.user("ada", "")
	token := f.login("ada")
	_, _, _, _ = f.Login(ctx, "ada", "a wrong secret", addr)
	if err := f.ChangePassword(ctx, f.accepted(token), password, "another long password", addr); err != nil {
		t.Fatal(err)
	}
	events, err := f.store.ListAudit(ctx, "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		got = append(got, e.Action+" "+e.Outcome)
		all := strings.Join([]string{e.ActorID, e.ActorName, e.ObjectID, e.RemoteAddr}, " ")
		for k, v := range e.Details {
			all += k + v
		}
		for _, secret := range []string{password, "a wrong secret", "another long password", token} {
			if strings.Contains(all, secret) {
				t.Errorf("secret in the audit: %+v", e)
			}
		}
		if e.RemoteAddr != addr || e.ActorName != "ada" {
			t.Errorf("event = %+v", e)
		}
	}
	if want := "auth.password success,auth.login failure,auth.login success"; strings.Join(got, ",") != want {
		t.Errorf("events = %v", got)
	}
	if f.log.Len() != 0 {
		t.Errorf("log = %s", f.log.String())
	}
}

func TestCleanup(t *testing.T) {
	f := setup(t)
	f.user("ada", "")
	token := f.login("ada")
	if err := f.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	f.accepted(token)
	f.clock = f.clock.Add(13 * time.Hour)
	if err := f.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	f.clock = f.clock.Add(-13 * time.Hour)
	f.rejected(token, "session removed by the cleanup")
}

// A database failure must not be reported as wrong credentials, nor let anybody in.
func TestDatabaseFailure(t *testing.T) {
	f := setup(t)
	f.user("ada", "")
	token := f.login("ada")
	key, _, err := f.CreateKey(ctx, f.store, f.project("web").ID, "ci", authz.Viewer, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	for _, tok := range []string{token, key} {
		if p, err := f.Authenticate(gone, tok); err == nil || errors.Is(err, ErrUnauthenticated) || p.Kind != "" {
			t.Errorf("authenticate: %+v, %v", p, err)
		}
	}
	if tok, _, _, err := f.Login(gone, "ada", password, addr); err == nil || errors.Is(err, ErrUnauthenticated) || tok != "" {
		t.Errorf("login: %v", err)
	}
	if err := f.Logout(gone, token); err == nil {
		t.Error("logout reported as done")
	}
}
