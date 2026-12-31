package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/store/postgres"
	"github.com/joeg-ita/chark/internal/vulndb"
)

type scanFixture struct {
	t *testing.T
	store.Store
	project store.Project
	target  store.Target
	now     time.Time
}

func scans(t *testing.T) *scanFixture {
	t.Helper()
	t.Parallel()
	f := &scanFixture{t: t, Store: pgtest.Store(t), now: time.Now().Truncate(time.Microsecond)}
	p, err := f.CreateProject(context.Background(), store.Project{Slug: "web", Name: "Web", CreatedAt: f.now})
	if err != nil {
		t.Fatal(err)
	}
	f.project = p
	if f.target, err = f.CreateTarget(context.Background(), store.Target{ProjectID: p.ID, Slug: "app", Name: "App", CreatedAt: f.now}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *scanFixture) add(name string) store.Scan {
	f.t.Helper()
	s, err := f.CreateScan(context.Background(), store.Scan{ProjectID: f.project.ID, CreatedByKind: authz.KindUser, CreatedByID: "u", CreatedByName: "ada",
		CreatedAt: f.now, TargetID: f.target.ID, Name: name, Kind: store.KindFile, Upload: "up-" + name, SHA256: "ab", Size: 3}, store.Quota{Queue: 100})
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func (f *scanFixture) claim(lease string) store.Scan {
	f.t.Helper()
	s, err := f.ClaimScan(context.Background(), lease, f.now.Add(time.Minute), f.now, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func (f *scanFixture) status(id string, want store.Status) store.Scan {
	f.t.Helper()
	s, err := f.Scan(context.Background(), f.project.ID, id)
	if err != nil || s.Status != want {
		f.t.Errorf("scan %s: %s, %v, want %s", s.Name, s.Status, err, want)
	}
	if s.Status.Finished() != (s.FinishedAt != nil) || (s.Status == store.Running) != (s.Lease != "") {
		f.t.Errorf("inconsistent scan: %+v", s)
	}
	return s
}

func TestScanLifecycle(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	if _, err := f.ClaimScan(ctx, "l", f.now, f.now, 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("empty queue: %v", err)
	}
	a, b := f.add("a"), f.add("b")
	if a.Status != store.Queued || b.Seq <= a.Seq || string(a.Options) != "{}" {
		t.Errorf("a = %+v", a)
	}
	if got := f.claim("l1"); got.ID != a.ID || got.Status != store.Running || got.Attempts != 1 || !got.StartedAt.Equal(f.now) {
		t.Errorf("claimed %+v", got)
	}
	if n, err := f.CountQueued(ctx); n != 1 || err != nil {
		t.Errorf("queued: %d, %v", n, err)
	}
	if as, err := f.ActiveScans(ctx); len(as) != 2 || err != nil {
		t.Errorf("active: %+v, %v", as, err)
	}
	if err := f.DeleteScan(ctx, f.project.ID, a.ID); !errors.Is(err, store.ErrActive) {
		t.Errorf("deleting a running scan: %v", err)
	}
	if cancel, err := f.RenewScan(ctx, "l1", f.now.Add(time.Hour)); cancel || err != nil {
		t.Errorf("renew: %v, %v", cancel, err)
	}
	if err := f.FinishScan(ctx, "l1", store.ScanOutcome{Status: store.Succeeded, GitCommit: "c", Result: []byte("data"), Vulnerabilities: []byte(`{"high": 1}`)}, f.now); err != nil {
		t.Fatal(err)
	}
	if s := f.status(a.ID, store.Succeeded); s.GitCommit != "c" || string(s.Vulnerabilities) != `{"high": 1}` {
		t.Errorf("finished: %+v", s)
	}
	if d, err := f.ScanResult(ctx, a.ID); string(d) != "data" || err != nil {
		t.Errorf("result: %q, %v", d, err)
	}
	// The worker has nothing left; neither does who has no lease.
	for _, lease := range []string{"l1", ""} {
		if _, err := f.RenewScan(ctx, lease, f.now); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("renew with %q: %v", lease, err)
		}
		if err := f.FinishScan(ctx, lease, store.ScanOutcome{Status: store.Failed}, f.now); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("finish with %q: %v", lease, err)
		}
		if err := f.ReleaseScan(ctx, lease, f.now); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("release with %q: %v", lease, err)
		}
	}
	if _, err := f.CancelScan(ctx, f.project.ID, a.ID, f.now); !errors.Is(err, store.ErrFinished) {
		t.Errorf("canceling a finished scan: %v", err)
	}
	if s, err := f.CancelScan(ctx, f.project.ID, b.ID, f.now); err != nil || s.Status != store.Canceled {
		t.Errorf("canceling a waiting scan: %+v, %v", s, err)
	}
	if l, err := f.ListScans(ctx, f.project.ID, "", 0, 1); err != nil || len(l) != 1 || l[0].ID != b.ID {
		t.Errorf("list: %+v, %v", l, err)
	}
	if l, err := f.ListScans(ctx, f.project.ID, "", b.Seq, 10); err != nil || len(l) != 1 || l[0].ID != a.ID {
		t.Errorf("second page: %+v, %v", l, err)
	}
	if err := f.DeleteScan(ctx, f.project.ID, a.ID); err != nil {
		t.Error(err)
	}
	if _, err := f.ScanResult(ctx, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("result of a deleted scan: %v", err)
	}
	other, err := f.CreateProject(ctx, store.Project{Slug: "other", Name: "o", CreatedAt: f.now})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{a.ID, "not a uuid"} {
		_, err1 := f.Scan(ctx, f.project.ID, id)
		_, err2 := f.CancelScan(ctx, f.project.ID, id, f.now)
		if err := f.DeleteScan(ctx, f.project.ID, id); !errors.Is(err, store.ErrNotFound) || !errors.Is(err1, store.ErrNotFound) || !errors.Is(err2, store.ErrNotFound) {
			t.Errorf("missing scan %q: %v, %v, %v", id, err, err1, err2)
		}
	}
	if _, err := f.Scan(ctx, other.ID, b.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("scan of another project: %v", err)
	}
}

func TestReleaseAndExpire(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	s := f.add("a")
	f.claim("l1")
	if err := f.ReleaseScan(ctx, "l1", f.now); err != nil {
		t.Fatal(err)
	}
	if got := f.status(s.ID, store.Queued); got.Attempts != 0 || got.StartedAt != nil {
		t.Errorf("released: %+v", got)
	}
	late := f.now.Add(2 * time.Minute)
	f.claim("l2")
	if n, err := f.ExpireScans(ctx, f.now); n != 0 || err != nil {
		t.Errorf("valid lease: %d, %v", n, err)
	}
	if n, err := f.ExpireScans(ctx, late); n != 1 || err != nil {
		t.Errorf("first expiry: %d, %v", n, err)
	}
	f.status(s.ID, store.Queued)
	f.claim("l3")
	if n, err := f.ExpireScans(ctx, late); n != 1 || err != nil {
		t.Errorf("second expiry: %d, %v", n, err)
	}
	if got := f.status(s.ID, store.Failed); got.Error == "" {
		t.Errorf("failed without an error: %+v", got)
	}

	// A scan that was being canceled does not go back in the queue.
	for i, end := range []func(lease string) error{
		func(l string) error { return f.ReleaseScan(ctx, l, f.now) },
		func(string) error { _, err := f.ExpireScans(ctx, late); return err },
	} {
		s := f.add(fmt.Sprint(i))
		lease := fmt.Sprint("c", i)
		f.claim(lease)
		if got, err := f.CancelScan(ctx, f.project.ID, s.ID, f.now); err != nil || got.Status != store.Running {
			t.Errorf("canceling a running scan: %+v, %v", got, err)
		}
		if cancel, err := f.RenewScan(ctx, lease, f.now); !cancel || err != nil {
			t.Errorf("the worker is not told: %v, %v", cancel, err)
		}
		if err := end(lease); err != nil {
			t.Error(err)
		}
		f.status(s.ID, store.Canceled)
	}
}

// Many workers and few scans: each one is taken once.
func TestConcurrentClaims(t *testing.T) {
	f := scans(t)
	for i := range 10 {
		f.add(fmt.Sprint(i))
	}
	var mu sync.Mutex
	taken := map[string]int{}
	var wg sync.WaitGroup
	for w := range 6 {
		wg.Go(func() {
			for i := 0; ; i++ {
				s, err := f.ClaimScan(context.Background(), fmt.Sprint(w, "-", i), f.now.Add(time.Hour), f.now, 0)
				if errors.Is(err, store.ErrNotFound) {
					return
				}
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				taken[s.ID]++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if len(taken) != 10 {
		t.Errorf("%d scans taken", len(taken))
	}
	for id, n := range taken {
		if n != 1 {
			t.Errorf("%s taken %d times", id, n)
		}
	}
}

func TestQueueLimit(t *testing.T) {
	f := scans(t)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = f.CreateScan(context.Background(), store.Scan{ProjectID: f.project.ID, CreatedAt: f.now, TargetID: f.target.ID, Name: "x",
				Kind: store.KindGit, GitURL: "https://h/x", Options: []byte(`{"maxDepth":1}`)}, store.Quota{Queue: 3})
		})
	}
	wg.Wait()
	ok, full := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, store.ErrQueueFull):
			full++
		default:
			t.Error(err)
		}
	}
	if ok != 3 || full != 5 {
		t.Errorf("%d accepted, %d refused", ok, full)
	}
	if _, err := f.CreateScan(context.Background(), store.Scan{ProjectID: f.project.ID, CreatedAt: f.now, TargetID: f.target.ID, Name: "x", Kind: store.KindFile}, store.Quota{Queue: 10}); !errors.Is(err, store.ErrInvalid) {
		t.Errorf("file without an upload: %v", err)
	}
}

// A project that asks for many scans does not make the others wait for all of them.
func TestProjectsTakeTurns(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	add := func(slug string, n int) {
		t.Helper()
		p := must[store.Project](t)(f.CreateProject(ctx, store.Project{Slug: slug, Name: slug, CreatedAt: f.now}))
		target, _, err := f.EnsureTarget(ctx, store.Target{ProjectID: p.ID, Slug: "x", Name: "X", CreatedAt: f.now})
		if err != nil {
			t.Fatal(err)
		}
		for i := range n {
			must[store.Scan](t)(f.CreateScan(ctx, store.Scan{ProjectID: p.ID, TargetID: target.ID, CreatedAt: f.now, Name: fmt.Sprint(slug, i), Kind: store.KindFile, Upload: "u"}, store.Quota{}))
		}
	}
	add("a", 5)
	add("b", 2)
	add("c", 1)
	// One worker: each scan ends before the next one.
	var got []string
	for i := range 4 {
		f.now = f.now.Add(time.Second)
		sc := must[store.Scan](t)(f.ClaimScan(ctx, fmt.Sprint(i), f.now.Add(time.Hour), f.now, 0))
		ok(t, f.FinishScan(ctx, sc.Lease, store.ScanOutcome{Status: store.Failed}, f.now))
		got = append(got, sc.Name)
	}
	if want := []string{"a0", "b0", "c0", "a1"}; !slices.Equal(got, want) {
		t.Errorf("one worker: %v, want %v", got, want)
	}
	// Many workers: who has fewer running goes first, and nobody has more than two.
	got = nil
	for i := range 3 {
		got = append(got, must[store.Scan](t)(f.ClaimScan(ctx, fmt.Sprint("m", i), f.now.Add(time.Hour), f.now, 2)).Name)
	}
	if want := []string{"b1", "a2", "a3"}; !slices.Equal(got, want) {
		t.Errorf("many workers: %v, want %v", got, want)
	}
	_, err := f.ClaimScan(ctx, "more", f.now, f.now, 2)
	is(t, "over the limit of a project", err, store.ErrNotFound)
	if sc := must[store.Scan](t)(f.ClaimScan(ctx, "more", f.now, f.now, 0)); sc.Name != "a4" {
		t.Errorf("without a limit: %s", sc.Name)
	}
}

func TestProjectQuota(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	other := must[store.Project](t)(f.CreateProject(ctx, store.Project{Slug: "other", Name: "x", CreatedAt: f.now}))
	quota := store.Quota{Queue: 10, ProjectQueue: 2, ProjectBytes: 100}
	add := func(size int64) error {
		_, err := f.CreateScan(ctx, store.Scan{ProjectID: f.project.ID, TargetID: f.target.ID, CreatedAt: f.now, Name: "x", Kind: store.KindFile, Upload: "u", Size: size}, quota)
		return err
	}
	ok(t, add(1000)) // alone, it has only the limit of the uploads
	is(t, "bytes", add(1), store.ErrProjectQueue)
	f.claim("l")
	is(t, "bytes of a running scan", add(1), store.ErrProjectQueue)
	ok(t, f.FinishScan(ctx, "l", store.ScanOutcome{Status: store.Failed}, f.now))
	ok(t, add(50))
	ok(t, add(50))
	is(t, "scans", add(0), store.ErrProjectQueue)
	ok(t, f.CheckQuota(ctx, other.ID, 100, quota))
	is(t, "everybody", f.CheckQuota(ctx, other.ID, 0, store.Quota{Queue: 2}), store.ErrQueueFull)
	ok(t, f.CheckQuota(ctx, f.project.ID, 1<<40, store.Quota{}))
}

func TestGitCredentials(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	u, err := f.CreateUser(ctx, store.User{Username: "ada", PasswordHash: "x", CreatedAt: f.now})
	if err != nil {
		t.Fatal(err)
	}
	c := store.GitCredential{ProjectID: f.project.ID, Host: "github.com", Username: "git", Token: []byte{1}, CreatedBy: u.ID, UpdatedAt: f.now}
	if err := f.SetGitCredential(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.Username, c.Token = "bot", []byte{2}
	if err := f.SetGitCredential(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.Host = "a.example"
	if err := f.SetGitCredential(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, err := f.GitCredential(ctx, f.project.ID, "github.com")
	if err != nil || got.Username != "bot" || got.Token[0] != 2 || got.CreatedByName != "ada" {
		t.Errorf("credential: %+v, %v", got, err)
	}
	if l, err := f.ListGitCredentials(ctx, f.project.ID); err != nil || len(l) != 2 || l[0].Host != "a.example" {
		t.Errorf("list: %+v, %v", l, err)
	}
	for _, want := range []error{nil, store.ErrNotFound} {
		if err := f.DeleteGitCredential(ctx, f.project.ID, "github.com"); !errors.Is(err, want) {
			t.Errorf("delete: %v, want %v", err, want)
		}
	}
}

func TestVEXDocuments(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	u, err := f.CreateUser(ctx, store.User{Username: "ada", PasswordHash: "x", CreatedAt: f.now})
	if err != nil {
		t.Fatal(err)
	}
	d := store.VEXDocument{ProjectID: f.project.ID, Name: "triage", Data: []byte(`{"a":1}`), Statements: 1, CreatedBy: u.ID, UpdatedAt: f.now}
	for _, change := range []func(){func() {}, func() { d.Data, d.Statements = []byte(`{"a":2}`), 2 }, func() { d.Name = "Another" }} {
		change()
		if err := f.SetVEX(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := f.VEX(ctx, f.project.ID, "triage"); err != nil || string(got.Data) != `{"a":2}` || got.Statements != 2 || got.CreatedByName != "ada" {
		t.Errorf("document: %+v, %v", got, err)
	}
	if l, err := f.ListVEX(ctx, f.project.ID); err != nil || len(l) != 2 || l[0].Name != "Another" {
		t.Errorf("list: %+v, %v", l, err)
	}
	for _, want := range []error{nil, store.ErrNotFound} {
		if err := f.DeleteVEX(ctx, f.project.ID, "triage"); !errors.Is(err, want) {
			t.Errorf("delete: %v, want %v", err, want)
		}
	}
	if _, err := f.VEX(ctx, f.project.ID, "triage"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted: %v", err)
	}
}

func TestCryptoContexts(t *testing.T) {
	f, ctx := scans(t), context.Background()
	u, err := f.CreateUser(ctx, store.User{Username: "ada", PasswordHash: "x", CreatedAt: f.now})
	if err != nil {
		t.Fatal(err)
	}
	d := store.CryptoContext{ProjectID: f.project.ID, Name: "main", Data: []byte(`{"a":1}`), CreatedBy: u.ID, UpdatedAt: f.now}
	for _, change := range []func(){func() {}, func() { d.Data = []byte(`{"a":2}`) }, func() { d.Name = "Another" }} {
		change()
		if err := f.SetCryptoContext(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := f.CryptoContext(ctx, f.project.ID, "main"); err != nil || string(got.Data) != `{"a":2}` || got.CreatedByName != "ada" {
		t.Errorf("%+v, %v", got, err)
	}
	if l, err := f.ListCryptoContexts(ctx, f.project.ID); err != nil || len(l) != 2 || l[0].Name != "Another" {
		t.Errorf("%+v, %v", l, err)
	}
	for _, want := range []error{nil, store.ErrNotFound} {
		if err := f.DeleteCryptoContext(ctx, f.project.ID, "main"); !errors.Is(err, want) {
			t.Errorf("%v, want %v", err, want)
		}
	}
	if _, err := f.CryptoContext(ctx, f.project.ID, "main"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted: %v", err)
	}
}

func TestPolicies(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	p := store.Policy{ProjectID: f.project.ID, Name: "release", Rego: "a", UpdatedAt: f.now}
	for _, change := range []func(){func() {}, func() { p.Rego = "b" }, func() { p.Name = "all" }} {
		change()
		if err := f.SetPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if l, err := f.ListPolicies(ctx, f.project.ID); err != nil || len(l) != 2 || l[0].Name != "all" || l[1].Rego != "b" || l[1].CreatedByName != "" {
		t.Errorf("list: %+v, %v", l, err)
	}
	for _, want := range []error{nil, store.ErrNotFound} {
		if err := f.DeletePolicy(ctx, f.project.ID, "all"); !errors.Is(err, want) {
			t.Errorf("delete: %v, want %v", err, want)
		}
	}
}

func TestDeleteOldScans(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	retention := func(p store.Project, settings string, archived bool) {
		t.Helper()
		if _, err := f.UpdateProject(ctx, p.ID, store.ProjectUpdate{Settings: []byte(settings), Archived: &archived}, f.now); err != nil {
			t.Fatal(err)
		}
	}
	finish := func(target string, at time.Time) store.Scan {
		t.Helper()
		s := f.add(target)
		f.claim(target)
		if err := f.FinishScan(ctx, target, store.ScanOutcome{Status: store.Succeeded, Result: []byte("x")}, at); err != nil {
			t.Fatal(err)
		}
		return s
	}
	gone := func(want int) {
		t.Helper()
		got, err := f.DeleteOldScans(ctx, f.now)
		if err != nil || got[f.project.ID] != want || want == 0 && len(got) != 0 {
			t.Errorf("deleted %v, %v; want %d", got, err, want)
		}
	}
	old, recent := finish("old", f.now.Add(-49*time.Hour)), finish("recent", f.now.Add(-47*time.Hour))
	waiting := f.add("waiting")
	gone(0) // no retention
	retention(f.project, `{"retentionDays":0}`, false)
	gone(0)
	retention(f.project, `{"retentionDays":2}`, true)
	gone(0) // an archived project does not change
	retention(f.project, `{"retentionDays":2}`, false)
	gone(1)
	gone(0)
	if _, err := f.Scan(ctx, f.project.ID, old.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("old scan: %v", err)
	}
	if _, err := f.ScanResult(ctx, old.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("old result: %v", err)
	}
	f.status(recent.ID, store.Succeeded)
	f.status(waiting.ID, store.Queued)
}

func TestRecheck(t *testing.T) {
	f := scans(t)
	ctx := context.Background()
	if v, _, err := f.VulnVersion(ctx); v != 0 || err != nil {
		t.Errorf("no data: %d, %v", v, err)
	}
	st := f.Store.(*postgres.Store)
	for _, n := range []string{"npm", "maven"} {
		ok(t, st.ReplaceRecords(ctx, &vulndb.Feed{Name: n, UpdatedAt: f.now, CheckedAt: f.now}, records(nil, "a")))
	}
	version, age, err := f.VulnVersion(ctx)
	if version != 2 || age <= 0 || age > time.Minute || err != nil {
		t.Errorf("version: %d, %v, %v", version, age, err)
	}
	finish := func(lease string, seen int64) {
		t.Helper()
		ok(t, f.FinishScan(ctx, lease, store.ScanOutcome{Status: store.Succeeded, Result: []byte("x"), Vulnerabilities: []byte("{}"), VulnVersion: seen}, f.now))
	}
	a := f.add("a")
	f.claim("a")
	finish("a", 0)
	late := f.add("late")
	f.claim("late") // it is running while the first one is checked again

	// Two servers do not take the same one.
	ok(t, f.Tx(ctx, func(tx store.Store) error {
		sc, err := tx.ClaimRecheck(ctx, version)
		if err != nil || sc.ID != a.ID {
			t.Errorf("claimed %s, %v", sc.ID, err)
		}
		_, err = f.ClaimRecheck(ctx, version)
		is(t, "taken", err, store.ErrNotFound)
		return nil
	}))
	created, err := f.FinishRecheck(ctx, a.ID, version, f.now, &store.ScanOutcome{Vulnerabilities: []byte(`{"high":1}`), Result: []byte("y")}, "me")
	if err != nil || created.RecheckOf != a.ID || created.CreatedByName != "me" || created.TargetID != a.TargetID || created.Status != store.Succeeded {
		t.Fatalf("created: %+v, %v", created, err)
	}
	if b, err := f.ScanResult(ctx, created.ID); err != nil || string(b) != "y" {
		t.Errorf("result: %q, %v", b, err)
	}
	_, err = f.ClaimRecheck(ctx, version)
	is(t, "seen", err, store.ErrNotFound)

	// What was read later counts more, even if the recheck was made after it.
	finish("late", 0)
	if tg := must[store.Target](t)(f.Target(ctx, f.project.ID, late.Target)); tg.LastScanID != late.ID {
		t.Errorf("last scan: %s, want %s", tg.LastScanID, late.ID)
	}
	if sc := must[store.Scan](t)(f.ClaimRecheck(ctx, version)); sc.ID != late.ID {
		t.Errorf("claimed %s, want %s", sc.ID, late.ID)
	}
	if none, err := f.FinishRecheck(ctx, late.ID, version, f.now, nil, ""); none.ID != "" || err != nil {
		t.Errorf("unchanged: %+v, %v", none, err)
	}
	if sc := must[store.Scan](t)(f.Scan(ctx, f.project.ID, late.ID)); sc.CheckedAt == nil || sc.RecheckOf != "" {
		t.Errorf("checked: %+v", sc)
	}

	archived := true
	must[store.Project](t)(f.UpdateProject(ctx, f.project.ID, store.ProjectUpdate{Archived: &archived}, f.now))
	_, err = f.ClaimRecheck(ctx, version+1)
	is(t, "archived", err, store.ErrNotFound)
	_, err = f.FinishRecheck(ctx, "00000000-0000-0000-0000-000000000000", version, f.now, nil, "")
	is(t, "missing", err, store.ErrNotFound)
}
