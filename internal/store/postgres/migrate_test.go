package postgres

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/joeg-ita/chark/internal/store"
	"time"

	"github.com/joeg-ita/chark/internal/vulndb"
)

func TestTranslateKeepsOtherErrors(t *testing.T) {
	boom := errors.New("boom")
	if translate(boom) != boom || translate(nil) != nil {
		t.Error("unrelated errors must not change")
	}
	if errors.Is(translate(boom), store.ErrNotFound) {
		t.Error("translated as not found")
	}
}

func TestLoadMigrations(t *testing.T) {
	all, err := loadMigrations(migrationFiles)
	if err != nil || len(all) == 0 || all[0].name != "identity" {
		t.Fatalf("embedded migrations: %v, %v", all, err)
	}
	file := &fstest.MapFile{Data: []byte("SELECT 1")}
	for name, fsys := range map[string]fstest.MapFS{
		"gap":       {"migrations/0001_a.sql": file, "migrations/0003_c.sql": file},
		"duplicate": {"migrations/0001_a.sql": file, "migrations/0001_b.sql": file},
		"no number": {"migrations/first.sql": file},
	} {
		if _, err := loadMigrations(fsys); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// tempStore cannot use pgtest, which imports this package: it creates its own schema.
func tempStore(t *testing.T, schema string) *Store {
	t.Helper()
	url := os.Getenv("CHARK_TEST_DATABASE_URL")
	if url == "" {
		t.Fatal("CHARK_TEST_DATABASE_URL not set: run \"make db-up\", then the tests with make")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
		pool.Close()
	})
	if _, err := pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatalf("test database not available (run \"make db-up\"): %v", err)
	}
	return &Store{queries: queries{pool}, pool: pool}
}

func TestMigrate(t *testing.T) {
	ctx := context.Background()
	s := tempStore(t, "migrate_"+strings.ToLower(rand.Text()))
	all := []migration{{1, "one", "CREATE TABLE one (id int)"}, {2, "two", "CREATE TABLE two (id int)"}}

	// A failure leaves nothing behind, not even the migrations before it.
	if _, err := s.migrate(ctx, append(all[:2:2], migration{3, "bad", "CREATE TABLE one (id int)"})); err == nil || !strings.Contains(err.Error(), "migration 3 (bad)") {
		t.Fatalf("broken migration: %v", err)
	}

	// Servers starting together: the migrations are applied once.
	var mu sync.Mutex
	var wg sync.WaitGroup
	total := 0
	for range 5 {
		wg.Go(func() {
			n, err := s.migrate(ctx, all[:1])
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			total += n
			mu.Unlock()
		})
	}
	wg.Wait()
	if total != 1 {
		t.Errorf("applied %d times", total)
	}

	for _, want := range []int{1, 0} { // only the missing one, then nothing
		if n, err := s.migrate(ctx, all); n != want || err != nil {
			t.Errorf("applied %d, %v; want %d", n, err, want)
		}
	}
	if _, err := s.migrate(ctx, all[:1]); err == nil || !strings.Contains(err.Error(), "newer than this binary") {
		t.Errorf("newer database: %v", err)
	}
}

// The scans made before the targets existed get one.
func TestTargetsOfOldScans(t *testing.T) {
	ctx := context.Background()
	s := tempStore(t, "migrate_"+strings.ToLower(rand.Text()))
	all, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.migrate(ctx, all[:2]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `WITH p AS (INSERT INTO projects (slug, name, created_at) VALUES ('web', 'Web', now()) RETURNING id)
		INSERT INTO scans (project_id, created_by_kind, created_by_id, created_by_name, created_at, target, kind, upload, git_url)
		SELECT p.id, 'user', 'u', 'ada', now(), v.* FROM p, (VALUES
			('App.jar', 'file', 'u', ''), ('app jar', 'file', 'u', ''), ('日本', 'file', 'u', ''),
			('demo', 'git', '', 'https://h/a/demo.git'), ('demo', 'git', '', 'https://h/a/demo.git'),
			('lib', 'git', '', 'https://h/a/lib'), ('lib', 'git', '', 'https://h/b/lib'), ('lib', 'directory', 'u', '')) v`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.migrate(ctx, all); err != nil {
		t.Fatal(err)
	}
	p, err := s.ProjectBySlug(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := s.ListTargets(ctx, p.ID, store.Page{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range ts {
		l, err := s.ListScans(ctx, p.ID, x.ID, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		got[x.Slug] = fmt.Sprint(len(l), " ", x.RepoKey)
	}
	if want := map[string]string{"app-jar": "2 ", "target": "1 ", "demo": "2 h/a/demo", "lib": "3 "}; !maps.Equal(got, want) {
		t.Errorf("targets %q, want %q", got, want)
	}
}

// The vulnerability data of a server that is upgraded stays, also the next time it is loaded.
func TestMigrateVulnVersions(t *testing.T) {
	ctx := context.Background()
	s := tempStore(t, "migrate_"+strings.ToLower(rand.Text()))
	all, err := loadMigrations(migrationFiles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.migrate(ctx, all[:7]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `INSERT INTO vuln_advisories VALUES ('npm', 'a', '{"id":"X"}');
		INSERT INTO vuln_kev VALUES ('CVE-1', '2021-12-10', '', false), ('CVE-2', '2021-12-10', '2021-12-24', true);
		INSERT INTO vuln_feeds VALUES ('npm', 'n', now(), now(), 1), ('kev', 'k', now(), now(), 2), ('epss', 'e', now(), now(), 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.migrate(ctx, all); err != nil {
		t.Fatal(err)
	}
	if r, err := s.Advisories(ctx, "npm", []string{"a"}); err != nil || len(r) != 1 {
		t.Errorf("%v, %v", r, err)
	}
	es, err := s.Exploits(ctx, []string{"CVE-1", "CVE-2"})
	if err != nil || len(es) != 2 || es[0].KEV.Added != "2021-12-10" || es[0].KEV.Ransomware || es[1].KEV.Due != "2021-12-24" || !es[1].KEV.Ransomware {
		t.Errorf("%+v, %v", es, err)
	}
	if fs, err := s.AsOf(time.Now().Add(time.Minute)).VulnFeeds(ctx); err != nil || len(fs) != 2 {
		t.Errorf("history: %+v, %v", fs, err)
	}
	f := &vulndb.Feed{Name: "npm", UpdatedAt: time.Now(), CheckedAt: time.Now()}
	if err := s.ReplaceRecords(ctx, f, func(yield func(vulndb.Record, error) bool) {
		yield(vulndb.Record{Key: "a", Data: []byte(`{"id":"X"}`)}, nil)
	}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM vuln_records WHERE feed = 'npm'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the same record was written again: %d, %v", n, err)
	}
}
