package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/store"
)

func TestWebhooks(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	hook := store.Webhook{ProjectID: f.project.ID, Name: "b", Host: "h", Sealed: []byte{1}, Format: "json", Threshold: "high", UpdatedAt: f.now}
	if err := f.SetWebhook(ctx, hook); err != nil {
		t.Fatal(err)
	}
	hook.Host = "other"
	other := hook
	other.Name = "a"
	if err := errors.Join(f.SetWebhook(ctx, hook), f.SetWebhook(ctx, other)); err != nil {
		t.Fatal(err)
	}
	if l, err := f.ListWebhooks(ctx, f.project.ID); err != nil || len(l) != 2 || l[0].Name != "a" || l[1].Host != "other" {
		t.Errorf("%+v, %v", l, err)
	}
	if _, err := f.Webhook(ctx, f.project.ID, "x"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}

	add := func(id, hook string, at time.Time) {
		t.Helper()
		if err := f.AddDelivery(ctx, store.Delivery{ID: id, ProjectID: f.project.ID, Webhook: hook, Body: []byte(id), CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	claim := func(at time.Time, want string, attempts int) store.Delivery {
		t.Helper()
		d, err := f.ClaimDelivery(ctx, at.Add(time.Minute), at)
		if want == "" && errors.Is(err, store.ErrNotFound) {
			return d
		}
		if err != nil || d.ID != want || d.Attempts != attempts || string(d.Body) != want {
			t.Fatalf("claimed %+v, %v; want %q", d, err, want)
		}
		return d
	}
	add("lost", "gone", f.now) // the webhook does not exist: nothing to do
	add("two", "b", f.now.Add(time.Second))
	add("one", "b", f.now)
	claim(f.now.Add(-time.Second), "", 0)
	one := claim(f.now.Add(time.Second), "one", 1)
	two := claim(f.now.Add(time.Second), "two", 1)
	claim(f.now.Add(time.Second), "", 0) // both are being sent
	two.NextAt, two.EndedAt = nil, &f.now
	if err := f.FinishDelivery(ctx, two); err != nil {
		t.Fatal(err)
	}

	// The server that had it gave no answer: another one takes it, and the first is ignored.
	late := one
	one = claim(f.now.Add(2*time.Minute), "one", 2)
	late.NextAt, late.EndedAt = nil, &f.now
	if err := f.FinishDelivery(ctx, late); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("late: %v", err)
	}
	next := f.now.Add(time.Hour)
	one.NextAt, one.Error = &next, "500"
	if err := f.FinishDelivery(ctx, one); err != nil {
		t.Fatal(err)
	}
	claim(f.now.Add(10*time.Minute), "", 0)
	if l, err := f.ListDeliveries(ctx, f.project.ID, "b", 10); err != nil || len(l) != 2 || l[0].ID != "one" || l[0].Error != "500" || !l[0].NextAt.Equal(next) || l[1].EndedAt == nil {
		t.Errorf("%+v, %v", l, err)
	}
	if err := f.DeleteOldDeliveries(ctx, f.now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if l, _ := f.ListDeliveries(ctx, f.project.ID, "b", 10); len(l) != 1 || l[0].ID != "one" { // it is not over
		t.Errorf("%+v", l)
	}
	if err := f.DeleteWebhook(ctx, f.project.ID, "b"); err != nil {
		t.Fatal(err)
	}
	claim(next, "", 0)
	if err := f.DeleteWebhook(ctx, f.project.ID, "b"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("removed twice: %v", err)
	}
}

func TestPreviousScan(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	hook := store.Webhook{ProjectID: f.project.ID, Name: "a", Host: "h", Sealed: []byte{1}, Format: "json", Threshold: "high", UpdatedAt: f.now}
	if err := f.SetWebhook(ctx, hook); err != nil {
		t.Fatal(err)
	}
	finish := func(name string, status store.Status, ds ...store.Delivery) string {
		t.Helper()
		sc := f.add(name)
		f.claim(name)
		if err := f.FinishScan(ctx, name, store.ScanOutcome{Status: status, Result: []byte("r"), Deliveries: ds}, f.now); err != nil {
			t.Fatal(err)
		}
		return sc.ID
	}
	previous := func(of, want string) {
		t.Helper()
		if p, err := f.PreviousScan(ctx, of); want == "" && !errors.Is(err, store.ErrNotFound) || want != "" && (err != nil || p.ID != want) {
			t.Errorf("before %s: %s, %v, want %s", of, p.ID, err, want)
		}
	}
	first := finish("first", store.Succeeded)
	previous(first, "")
	finish("failed", store.Failed)
	running := f.add("running")
	previous(running.ID, first)
	// The recheck of the first one is newer than it, but older than what was read later.
	again, err := f.FinishRecheck(ctx, first, 1, f.now, &store.ScanOutcome{Result: []byte("r")}, "x")
	if err != nil {
		t.Fatal(err)
	}
	previous(running.ID, again.ID)
	previous(again.ID, first)
	f.claim("running")
	d := store.Delivery{ID: "d", ProjectID: f.project.ID, Webhook: "a", Body: []byte("x"), CreatedAt: f.now}
	if err := f.FinishScan(ctx, "running", store.ScanOutcome{Status: store.Succeeded, Result: []byte("r"), Deliveries: []store.Delivery{d}}, f.now); err != nil {
		t.Fatal(err)
	}
	if l, err := f.ListDeliveries(ctx, f.project.ID, "a", 10); err != nil || len(l) != 1 {
		t.Errorf("saved with the scan: %+v, %v", l, err)
	}
}
