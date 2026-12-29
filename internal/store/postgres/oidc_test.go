package postgres_test

import (
	"sync"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
)

func TestOIDCUser(t *testing.T) {
	s := open(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	const iss = "https://id.example"
	find := func(subject, name string, create bool) (store.User, bool, error) {
		return s.IdentityUser(ctx, store.Identity{Login: store.LoginOIDC, Issuer: iss, Subject: subject}, name, create, now)
	}
	refused := func(why, subject, name string, create bool) {
		t.Helper()
		_, created, err := find(subject, name, create)
		is(t, why, err, store.ErrNotFound)
		if created {
			t.Errorf("%s: created", why)
		}
	}

	root := addUser(t, s, "root", authz.SystemAdmin) // with a password
	refused("the user has a password", "1", "root", false)
	refused("the name is taken", "1", "root", true)
	refused("unknown", "1", "ada", false)
	refused("no name", "1", "", true)

	ada, err := s.CreateUser(ctx, store.User{Username: "ada", Login: store.LoginOIDC, CreatedAt: now})
	ok(t, err)
	u, created, err := find("1", "ada", false)
	if err != nil || created || u.ID != ada.ID {
		t.Fatalf("first login: %+v, %v, %v", u, created, err)
	}
	refused("the user is somebody else", "2", "ada", true)
	if u, _, err := find("1", "renamed", true); err != nil || u.ID != ada.ID || u.Username != "ada" {
		t.Errorf("new name at the provider: %+v, %v", u, err)
	}
	if _, _, err := s.IdentityUser(ctx, store.Identity{Login: store.LoginOIDC, Issuer: "https://other.example", Subject: "1"}, "ada", true, now); err == nil {
		t.Error("the same subject of another provider is somebody else")
	}

	_, err = s.UpdateUser(ctx, ada.ID, store.UserUpdate{Disabled: ptr(true)}, now)
	ok(t, err)
	_, err = s.CreateUser(ctx, store.User{Username: "spare", Login: store.LoginOIDC, CreatedAt: now})
	ok(t, err)
	refused("disabled", "1", "ada", true)
	refused("disabled, with a new name", "1", "new", true)
	refused("disabled, with the name of a user who waits", "1", "spare", true)
	_, err = s.UpdateUser(ctx, ada.ID, store.UserUpdate{Disabled: ptr(false)}, now)
	ok(t, err)
	if u, _, err := find("1", "ada", false); err != nil || u.ID != ada.ID {
		t.Errorf("enabled again: %+v, %v", u, err)
	}

	// A new identity for the same user, then a password.
	_, err = s.UpdateUser(ctx, ada.ID, store.UserUpdate{Login: store.LoginOIDC}, now)
	ok(t, err)
	if u, _, err := find("2", "ada", false); err != nil || u.ID != ada.ID {
		t.Errorf("new identity: %+v, %v", u, err)
	}
	refused("the old identity", "1", "ada", false)
	_, err = s.UpdateUser(ctx, ada.ID, store.UserUpdate{PasswordHash: ptr("hash")}, now)
	ok(t, err)
	refused("back to a password", "2", "ada", true)
	_, err = s.UpdateUser(ctx, ada.ID, store.UserUpdate{Login: store.LoginLDAP}, now)
	ok(t, err)
	refused("the directory is not the provider", "3", "ada", true)
	if u, err := s.User(ctx, root.ID); err != nil || u.PasswordHash == "" {
		t.Errorf("root was changed: %+v, %v", u, err)
	}
}

// The first login of a person on several servers at once creates one user.
func TestOIDCUserConcurrent(t *testing.T) {
	s := open(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ids, creations := map[string]bool{}, 0
	for range 8 {
		wg.Go(func() {
			u, created, err := s.IdentityUser(ctx, store.Identity{Login: store.LoginOIDC, Issuer: "https://id.example", Subject: "1"}, "ada", true, time.Now())
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			ids[u.ID] = true
			if created {
				creations++
			}
		})
	}
	wg.Wait()
	if len(ids) != 1 || creations != 1 {
		t.Errorf("%d users, %d creations", len(ids), creations)
	}
}
