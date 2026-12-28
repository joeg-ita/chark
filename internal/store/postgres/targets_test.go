package postgres_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/store"
)

func TestTargets(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	mk := func(slug, ref string, after time.Duration) store.Target {
		t.Helper()
		out, err := f.CreateTarget(ctx, store.Target{ProjectID: f.project.ID, Slug: slug, Name: slug, RepoURL: "https://h/r", RepoRef: ref, RepoKey: "h/r", CreatedAt: f.now.Add(after)})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	newer, older := mk("newer", "v2", time.Hour), mk("older", "", 0)
	for ref, want := range map[string]string{"v2": newer.ID, "": older.ID, "v9": older.ID} {
		if got, err := f.TargetByRepo(ctx, f.project.ID, "h/r", ref); err != nil || got.ID != want {
			t.Errorf("by repository, ref %q: %+v, %v", ref, got, err)
		}
	}
	for _, key := range []string{"", "h/other"} { // "" would match those without a repository
		if _, err := f.TargetByRepo(ctx, f.project.ID, key, ""); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("by repository %q: %v", key, err)
		}
	}
	if got, created, err := f.EnsureTarget(ctx, store.Target{ProjectID: f.project.ID, Slug: "app", Name: "other", CreatedAt: f.now}); err != nil || created || got.ID != f.target.ID || got.Name != "App" {
		t.Errorf("existing: %+v, %v, %v", got, created, err)
	}
	if got, created, err := f.EnsureTarget(ctx, store.Target{ProjectID: f.project.ID, Slug: "lib", Name: "Lib", CreatedAt: f.now}); err != nil || !created || got.Slug != "lib" {
		t.Errorf("missing: %+v, %v, %v", got, created, err)
	}
	if l, err := f.ListTargets(ctx, f.project.ID, store.Page{After: "app", Limit: 2}); err != nil || len(l) != 2 || l[0].Slug != "lib" || l[1].Slug != "newer" {
		t.Errorf("page: %+v, %v", l, err)
	}
	bad := func(slug, name, url string) error {
		_, err := f.CreateTarget(ctx, store.Target{ProjectID: f.project.ID, Slug: slug, Name: name, RepoURL: url, CreatedAt: f.now})
		return err
	}
	is(t, "same slug", bad("app", "x", ""), store.ErrConflict)
	for _, err := range []error{bad("A", "x", ""), bad("x", "", ""), bad("x", strings.Repeat("x", 256), ""), bad("x", "x", "https://h/r")} {
		is(t, "invalid", err, store.ErrInvalid)
	}
	newer.Name, newer.RepoURL, newer.RepoRef, newer.RepoKey = "N", "", "", ""
	if got, err := f.UpdateTarget(ctx, newer); err != nil || got.Name != "N" || got.RepoURL != "" {
		t.Errorf("update: %+v, %v", got, err)
	}
	newer.Slug = "missing"
	_, err := f.UpdateTarget(ctx, newer)
	is(t, "updating a missing target", err, store.ErrNotFound)

	// Its scans.
	first, second := f.add("a"), f.add("b")
	got, err := f.Target(ctx, f.project.ID, "app")
	if err != nil || got.LastScanID != second.ID || got.LastScanStatus != store.Queued || !got.LastScanAt.Equal(f.now) || first.Target != "app" {
		t.Errorf("last scan: %+v, %v", got, err)
	}
	for id, want := range map[string]int{f.target.ID: 2, older.ID: 0, "": 2} {
		if l, err := f.ListScans(ctx, f.project.ID, id, 0, 10); err != nil || len(l) != want {
			t.Errorf("scans of %q: %d, %v", id, len(l), err)
		}
	}
	is(t, "deleting with active scans", f.DeleteTarget(ctx, f.project.ID, "app"), store.ErrActive)
	for _, s := range []store.Scan{first, second} {
		if _, err := f.CancelScan(ctx, f.project.ID, s.ID, f.now); err != nil {
			t.Fatal(err)
		}
	}
	other, err := f.CreateProject(ctx, store.Project{Slug: "other", Name: "o", CreatedAt: f.now})
	ok(t, err)
	is(t, "deleting from another project", f.DeleteTarget(ctx, other.ID, "app"), store.ErrNotFound)
	_, err = f.CreateScan(ctx, store.Scan{ProjectID: other.ID, TargetID: f.target.ID, CreatedAt: f.now, Name: "x", Kind: store.KindFile, Upload: "u"}, store.Quota{Queue: 10})
	is(t, "scan with the target of another project", err, store.ErrNotFound)
	ok(t, f.DeleteTarget(ctx, f.project.ID, "app"))
	_, err = f.Scan(ctx, f.project.ID, first.ID)
	is(t, "scan of a deleted target", err, store.ErrNotFound)
}
