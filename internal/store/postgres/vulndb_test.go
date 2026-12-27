package postgres_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/vulndb"
	"github.com/joeg-ita/chark/pkg/model"
)

func records(err error, names ...string) func(func(vulndb.Record, error) bool) {
	return func(yield func(vulndb.Record, error) bool) {
		for _, n := range names {
			if !yield(vulndb.Record{Key: n, Data: []byte(`{"id":"` + n + `"}`)}, nil) {
				return
			}
		}
		if err != nil {
			yield(vulndb.Record{}, err)
		}
	}
}

func exploits(es ...vulndb.Exploit) func(func(vulndb.Exploit, error) bool) {
	return func(yield func(vulndb.Exploit, error) bool) {
		for _, e := range es {
			if !yield(e, nil) {
				return
			}
		}
	}
}

func TestVulnDB(t *testing.T) {
	s := open(t)
	if fs, err := s.VulnFeeds(ctx); err != nil || len(fs) != 0 {
		t.Errorf("empty: %v, %v", fs, err)
	}
	is(t, "a feed never loaded", s.TouchFeed(ctx, "npm", now), store.ErrNotFound)

	npm := &vulndb.Feed{Name: "npm", ETag: "1", UpdatedAt: now, CheckedAt: now}
	maven := &vulndb.Feed{Name: "maven", UpdatedAt: now, CheckedAt: now}
	ok(t, s.ReplaceRecords(ctx, npm, records(nil, "a", "b", "a")))
	ok(t, s.ReplaceRecords(ctx, maven, records(nil, "a")))
	if r := must[[]vulndb.Record](t)(s.Advisories(ctx, "npm", []string{"a", "z"})); len(r) != 1 || npm.Records != 2 {
		t.Errorf("npm: %v, %d records", r, npm.Records)
	}
	// Loading one again replaces only its data; a failure changes nothing.
	npm.ETag = "2"
	ok(t, s.ReplaceRecords(ctx, npm, records(nil, "c")))
	broken := errors.New("broken")
	npm.ETag = "3"
	if err := s.ReplaceRecords(ctx, npm, records(broken, "d")); !errors.Is(err, broken) || strings.Contains(err.Error(), "COPY") {
		t.Errorf("failure: %v", err)
	}
	if err := s.ReplaceRecords(ctx, npm, func(yield func(vulndb.Record, error) bool) {
		yield(vulndb.Record{Key: "x", Data: []byte("{")}, nil)
	}); err == nil {
		t.Error("data that is not JSON accepted")
	}
	ok(t, s.TouchFeed(ctx, "npm", now.Add(time.Hour)))
	fs := must[[]vulndb.Feed](t)(s.VulnFeeds(ctx))
	if len(fs) != 2 || fs[0].Name != "maven" || fs[1].ETag != "2" || fs[1].Records != 1 || !fs[1].CheckedAt.Equal(now.Add(time.Hour)) || !fs[1].UpdatedAt.Equal(now) {
		t.Errorf("feeds: %+v", fs)
	}
	if r := must[[]vulndb.Record](t)(s.Advisories(ctx, "npm", []string{"a", "c", "d"})); len(r) != 1 || r[0].Key != "c" {
		t.Errorf("npm loaded again: %v", r)
	}
	if r := must[[]vulndb.Record](t)(s.Advisories(ctx, "maven", []string{"a"})); len(r) != 1 {
		t.Errorf("maven: %v", r)
	}
}

func TestExploits(t *testing.T) {
	s := open(t)
	kev := &model.Exploited{Added: "2021-12-10", Due: "2021-12-24", Ransomware: true}
	about := func(feed string, records ...vulndb.Record) {
		t.Helper()
		ok(t, s.ReplaceRecords(ctx, &vulndb.Feed{Name: feed, UpdatedAt: now, CheckedAt: now}, func(yield func(vulndb.Record, error) bool) {
			for _, r := range records {
				if !yield(r, nil) {
					return
				}
			}
		}))
	}
	about(vulndb.KEV, vulndb.Record{Key: "A", Data: []byte(`{"added":"2021-12-10","due":"2021-12-24","ransomware":true}`)}, vulndb.Record{Key: "B", Data: []byte(`{"added":""}`)})
	about(vulndb.EUVD, vulndb.Record{Key: "A", Data: []byte(`"EUVD-1"`)}, vulndb.Record{Key: "A", Data: []byte(`"EUVD-2"`)})
	about("nvd-2021", vulndb.Record{Key: "A", Data: []byte(`{"cwes":["CWE-1"]}`)})
	about("npm", vulndb.Record{Key: "A", Data: []byte(`{"id":"a package with the name of a CVE"}`)})
	ok(t, s.ReplaceScores(ctx, &vulndb.Feed{Name: vulndb.EPSS, UpdatedAt: now, CheckedAt: now}, exploits(vulndb.Exploit{CVE: "A", Score: &model.EPSS{Score: 0.5, Percentile: 0.9}}, vulndb.Exploit{CVE: "C", Score: &model.EPSS{}})))
	es := must[[]vulndb.Exploit](t)(s.Exploits(ctx, []string{"A", "B", "C", "D"}))
	slices.SortFunc(es, func(a, b vulndb.Exploit) int { return strings.Compare(a.CVE, b.CVE) })
	if len(es) != 3 || *es[0].KEV != *kev || es[0].Score.Percentile != 0.9 || es[1].KEV == nil || es[1].Score != nil || es[2].KEV != nil || es[2].Score == nil || len(es[0].EUVD) != 2 || es[0].NVD == nil {
		t.Errorf("%+v", es)
	}
	if err := s.ReplaceScores(ctx, &vulndb.Feed{Name: "npm"}, exploits()); err == nil {
		t.Error("exploits of npm accepted")
	}
	if err := s.ReplaceRecords(ctx, &vulndb.Feed{Name: vulndb.EPSS}, records(nil, "a")); err == nil {
		t.Error("records of EPSS accepted")
	}
	s.Close()
	if _, err := s.Exploits(ctx, []string{"A"}); err == nil {
		t.Error("no error without a database")
	}
}

// What was known at a time stays known, whatever is loaded later.
func TestAsOf(t *testing.T) {
	s := open(t)
	clock := func() (at time.Time) {
		t.Helper()
		time.Sleep(2 * time.Millisecond)
		at = time.Now()
		time.Sleep(2 * time.Millisecond)
		return at
	}
	names := func(d vulndb.Data) (out []string) {
		t.Helper()
		for _, r := range must[[]vulndb.Record](t)(d.Advisories(ctx, "npm", []string{"a", "b", "c"})) {
			out = append(out, r.Key)
		}
		slices.Sort(out)
		return out
	}
	npm := &vulndb.Feed{Name: "npm", UpdatedAt: now, CheckedAt: now}
	before := clock()
	ok(t, s.ReplaceRecords(ctx, npm, records(nil, "a", "b")))
	ok(t, s.ReplaceRecords(ctx, &vulndb.Feed{Name: vulndb.KEV, UpdatedAt: now, CheckedAt: now}, func(yield func(vulndb.Record, error) bool) { yield(vulndb.Record{Key: "A", Data: []byte(`{}`)}, nil) }))
	ok(t, s.ReplaceScores(ctx, &vulndb.Feed{Name: vulndb.EPSS, UpdatedAt: now, CheckedAt: now}, exploits(vulndb.Exploit{CVE: "A", Score: &model.EPSS{}})))
	first := clock()
	npm.UpdatedAt = now.Add(time.Hour)
	ok(t, s.ReplaceRecords(ctx, npm, records(nil, "b", "c")))
	ok(t, s.ReplaceRecords(ctx, &vulndb.Feed{Name: vulndb.KEV, UpdatedAt: now, CheckedAt: now}, records(nil)))
	second := clock()
	ok(t, s.ReplaceRecords(ctx, npm, records(nil, "a", "b"))) // a comes back

	for _, c := range []struct {
		data vulndb.Data
		want []string
	}{{s.AsOf(before), nil}, {s.AsOf(first), []string{"a", "b"}}, {s.AsOf(second), []string{"b", "c"}}, {s, []string{"a", "b"}}, {s.AsOf(time.Now().Add(time.Hour)), []string{"a", "b"}}} {
		if got := names(c.data); !slices.Equal(got, c.want) {
			t.Errorf("%v, want %v", got, c.want)
		}
	}
	if fs := must[[]vulndb.Feed](t)(s.AsOf(before).VulnFeeds(ctx)); len(fs) != 0 {
		t.Errorf("before everything: %+v", fs)
	}
	fs := must[[]vulndb.Feed](t)(s.AsOf(first).VulnFeeds(ctx))
	if len(fs) != 2 || fs[1].Name != "npm" || !fs[1].UpdatedAt.Equal(now) || fs[1].Records != 2 {
		t.Errorf("first: %+v", fs)
	}
	if es := must[[]vulndb.Exploit](t)(s.AsOf(first).Exploits(ctx, []string{"A"})); len(es) != 1 || es[0].KEV == nil || es[0].Score != nil {
		t.Errorf("exploits: %+v", es)
	}
	if es := must[[]vulndb.Exploit](t)(s.AsOf(second).Exploits(ctx, []string{"A"})); len(es) != 0 {
		t.Errorf("no longer exploited: %+v", es)
	}
}
