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
			if !yield(vulndb.Record{Package: n, Data: []byte(`{"id":"` + n + `"}`)}, nil) {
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
	ok(t, s.ReplaceAdvisories(ctx, npm, records(nil, "a", "b", "a")))
	ok(t, s.ReplaceAdvisories(ctx, maven, records(nil, "a")))
	if r := must[[]vulndb.Record](t)(s.Advisories(ctx, "npm", []string{"a", "z"})); len(r) != 2 || npm.Records != 3 {
		t.Errorf("npm: %v, %d records", r, npm.Records)
	}
	// Loading one again replaces only its data; a failure changes nothing.
	npm.ETag = "2"
	ok(t, s.ReplaceAdvisories(ctx, npm, records(nil, "c")))
	broken := errors.New("broken")
	npm.ETag = "3"
	if err := s.ReplaceAdvisories(ctx, npm, records(broken, "d")); !errors.Is(err, broken) || strings.Contains(err.Error(), "COPY") {
		t.Errorf("failure: %v", err)
	}
	if err := s.ReplaceAdvisories(ctx, npm, func(yield func(vulndb.Record, error) bool) {
		yield(vulndb.Record{Package: "x", Data: []byte("{")}, nil)
	}); err == nil {
		t.Error("data that is not JSON accepted")
	}
	ok(t, s.TouchFeed(ctx, "npm", now.Add(time.Hour)))
	fs := must[[]vulndb.Feed](t)(s.VulnFeeds(ctx))
	if len(fs) != 2 || fs[0].Name != "maven" || fs[1].ETag != "2" || fs[1].Records != 1 || !fs[1].CheckedAt.Equal(now.Add(time.Hour)) || !fs[1].UpdatedAt.Equal(now) {
		t.Errorf("feeds: %+v", fs)
	}
	if r := must[[]vulndb.Record](t)(s.Advisories(ctx, "npm", []string{"a", "c", "d"})); len(r) != 1 || r[0].Package != "c" {
		t.Errorf("npm loaded again: %v", r)
	}
	if r := must[[]vulndb.Record](t)(s.Advisories(ctx, "maven", []string{"a"})); len(r) != 1 {
		t.Errorf("maven: %v", r)
	}
}

func TestExploits(t *testing.T) {
	s := open(t)
	kev := &model.Exploited{Added: "2021-12-10", Due: "2021-12-24", Ransomware: true}
	ok(t, s.ReplaceExploits(ctx, &vulndb.Feed{Name: vulndb.KEV, UpdatedAt: now, CheckedAt: now}, exploits(vulndb.Exploit{CVE: "A", KEV: kev}, vulndb.Exploit{CVE: "B", KEV: &model.Exploited{}})))
	ok(t, s.ReplaceExploits(ctx, &vulndb.Feed{Name: vulndb.EPSS, UpdatedAt: now, CheckedAt: now}, exploits(vulndb.Exploit{CVE: "A", Score: &model.EPSS{Score: 0.5, Percentile: 0.9}}, vulndb.Exploit{CVE: "C", Score: &model.EPSS{}})))
	es := must[[]vulndb.Exploit](t)(s.Exploits(ctx, []string{"A", "B", "C", "D"}))
	slices.SortFunc(es, func(a, b vulndb.Exploit) int { return strings.Compare(a.CVE, b.CVE) })
	if len(es) != 3 || *es[0].KEV != *kev || es[0].Score.Percentile != 0.9 || es[1].KEV == nil || es[1].Score != nil || es[2].KEV != nil || es[2].Score == nil {
		t.Errorf("%+v", es)
	}
	if err := s.ReplaceExploits(ctx, &vulndb.Feed{Name: "npm"}, exploits()); err == nil {
		t.Error("exploits of npm accepted")
	}
	s.Close()
	if _, err := s.Exploits(ctx, []string{"A"}); err == nil {
		t.Error("no error without a database")
	}
}
