package store

import (
	"testing"
	"time"
)

func TestPageSize(t *testing.T) {
	for limit, want := range map[int]int{-1: MaxPage, 0: MaxPage, 1: 1, MaxPage: MaxPage, MaxPage + 1: MaxPage} {
		if got := (Page{Limit: limit}).Size(); got != want {
			t.Errorf("limit %d: %d, want %d", limit, got, want)
		}
	}
}

func TestAPIKeyActive(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		key  APIKey
		want bool
	}{
		{APIKey{ExpiresAt: now.Add(1)}, true},
		{APIKey{ExpiresAt: now}, false},
		{APIKey{ExpiresAt: now.Add(time.Hour), RevokedAt: &now}, false},
	} {
		if got := c.key.Active(now); got != c.want {
			t.Errorf("%+v: %v", c.key, got)
		}
	}
}

func TestProjectAuthz(t *testing.T) {
	now := time.Now()
	if a := (Project{ID: "p", ArchivedAt: &now}).Authz(); a.ID != "p" || !a.Archived {
		t.Errorf("archived: %+v", a)
	}
	if a := (Project{ID: "p"}).Authz(); a.Archived {
		t.Errorf("active: %+v", a)
	}
}

func TestLoginExternal(t *testing.T) {
	for l, want := range map[Login]bool{LoginPassword: false, LoginOIDC: true, LoginLDAP: true, "": false} {
		if l.External() != want {
			t.Errorf("%q: want %v", l, want)
		}
	}
}

func TestStatusFinished(t *testing.T) {
	for s, want := range map[Status]bool{Queued: false, Running: false, Succeeded: true, Failed: true, Canceled: true} {
		if s.Finished() != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}
