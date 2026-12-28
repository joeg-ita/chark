package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/metrics"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/postgres"
	"github.com/joeg-ita/chark/internal/vex"
	"github.com/joeg-ita/chark/internal/vulndb"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

func (f *fixture) scans() []store.Scan {
	f.t.Helper()
	all, err := f.st.ListScans(context.Background(), f.project.ID, "", 0, 50)
	if err != nil {
		f.t.Fatal(err)
	}
	return all
}

func TestRecheck(t *testing.T) {
	m := metrics.New(func(context.Context) (int, error) { return 0, nil })
	f := setup(t, func(c *Config) { c.Metrics = m })
	ctx, db := context.Background(), f.st.(*postgres.Store)
	f.svc.Vulns = db
	stop := f.start(f.svc) // Recheck is off: the test decides when
	first := f.finished(f.upload(store.KindDirectory, "app", targz(t, map[string]string{"requirements.txt": "Django==3.2.0\nlog4j==1\n"}), "{}").ID, store.Succeeded)
	f.finished(f.upload(store.KindDirectory, "app", targz(t, map[string]string{"requirements.txt": "Django==3.2.0\n"}), `{"asOf":"2026-01-01T00:00:00Z"}`).ID, store.Succeeded)
	stop()
	recheck := func(want int) []store.Scan {
		t.Helper()
		if err := f.svc.recheck(ctx); err != nil {
			t.Fatal(err)
		}
		all := f.scans()
		if len(all) != want {
			t.Fatalf("%d scans, want %d", len(all), want)
		}
		return all
	}
	recheck(2) // no data at all

	srv := vulntest.New(t)
	up := srv.Updater(t, db)
	update := func() {
		t.Helper()
		if err := up.Update(ctx, 0); err != nil {
			t.Fatal(err)
		}
	}
	update()
	f.svc.Settle = time.Hour
	recheck(2) // the update may not be over
	f.svc.Settle = 0

	// The data is new: the same content has another outcome.
	sc := recheck(3)[0]
	if sc.RecheckOf != first.ID || sc.Status != store.Succeeded || sc.CreatedByKind != "system" || sc.CheckedAt == nil || sc.SHA256 != first.SHA256 {
		t.Errorf("recheck: %+v", sc)
	}
	var v api.VulnSummary
	if err := json.Unmarshal(sc.Vulnerabilities, &v); err != nil || v.Critical != 1 || len(v.Unchecked) != 0 {
		t.Errorf("counts: %s, %v", sc.Vulnerabilities, err)
	}
	r, old := f.result(sc.ID), f.result(first.ID)
	if r.Metadata.RecheckedAt == nil || !r.Metadata.StartedAt.Equal(old.Metadata.StartedAt) || len(old.Vulnerabilities) != 0 || old.Metadata.RecheckedAt != nil {
		t.Errorf("results: %+v, %+v", r.Metadata, old.Metadata)
	}
	for _, w := range r.Metadata.Warnings {
		if strings.Contains(w.Message, "no vulnerability data") {
			t.Errorf("a warning of the first scan is still there: %v", w)
		}
	}
	if tg, err := f.st.Target(ctx, f.project.ID, "demo"); err != nil || tg.LastScanID == first.ID {
		t.Errorf("last scan: %v, %v", tg.LastScanID, err)
	}
	recheck(3) // already seen

	// Data that does not concern it: only the date changes.
	srv.Lock()
	srv.Files["/kev.json"] = append(srv.Files["/kev.json"], ' ')
	srv.Unlock()
	update()
	if again := recheck(3)[0]; again.ID != sc.ID || !again.CheckedAt.After(*sc.CheckedAt) {
		t.Errorf("unchanged: %+v", again)
	}

	// One is now used in attacks.
	srv.Lock()
	srv.Files["/kev.json"] = []byte(`{"dateReleased":"2026-12-21T12:00:00Z","vulnerabilities":[{"cveID":"CVE-2021-35042","dateAdded":"2026-12-21"}]}`)
	srv.Unlock()
	update()
	exploited := recheck(4)[0]
	if err := json.Unmarshal(exploited.Vulnerabilities, &v); err != nil || v.Exploited != 1 || exploited.RecheckOf != sc.ID {
		t.Errorf("exploited: %+v", exploited)
	}

	// A new assessment of the project applies too.
	doc := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"x","author":"me","timestamp":"2026-12-01T00:00:00Z","version":1,"statements":[
		{"vulnerability":{"name":"CVE-2021-35042"},"products":[{"@id":"pkg:pypi/django@3.2.0"}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}`
	if err := f.st.SetVEX(ctx, store.VEXDocument{ProjectID: f.project.ID, Name: "mine", Data: []byte(doc), Statements: 1, UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	recheck(4) // but only when the data changes
	srv.Lock()
	srv.Files["/kev.json"] = append(srv.Files["/kev.json"], ' ')
	srv.Unlock()
	update()
	if err := json.Unmarshal(recheck(5)[0].Vulnerabilities, &v); err != nil || v.NotAffected != 1 || v.Exploited != 0 {
		t.Errorf("assessed: %+v, %v", v, err)
	}

	// The first time there was no data to compare with: nothing is said to be new.
	ev, err := f.st.ListAudit(ctx, f.project.ID, 0, 10)
	if err != nil || len(ev) != 3 || ev[2].Action != "scan.recheck" || ev[2].Details["of"] != first.ID || ev[2].Details["new"] != "" || ev[1].Details["exploited"] != "1" || ev[0].Details["resolved"] != "1" {
		for _, x := range ev {
			t.Errorf("audit: %s %v, %v", x.Action, x.Details, err)
		}
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, l := range []string{`chark_rechecks_total{outcome="changed"} 3`, `chark_rechecks_total{outcome="unchanged"} 1`} {
		if !strings.Contains(w.Body.String(), l+"\n") {
			t.Errorf("metrics: no %s in\n%s", l, w.Body)
		}
	}
}

// The service does it by itself, and a result that cannot be read does not stop the others.
func TestRecheckLoop(t *testing.T) {
	f := setup(t, nil)
	ctx, db := context.Background(), f.st.(*postgres.Store)
	f.svc.Vulns, f.svc.Recheck = db, true
	broken := f.add(store.Scan{Kind: store.KindFile, Name: "x", Upload: "x"})
	if _, err := db.ClaimScan(ctx, "l", time.Now().Add(time.Minute), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if err := db.FinishScan(ctx, "l", store.ScanOutcome{Status: store.Succeeded, Result: []byte("not gzip")}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := vulntest.New(t).Updater(t, db).Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	f.start(f.svc)
	f.until(broken.ID, func(s store.Scan) bool { return s.CheckedAt != nil })
	if len(f.scans()) != 1 || !strings.Contains(f.log.String(), "the result cannot be read") {
		t.Errorf("%d scans\n%s", len(f.scans()), f.log.String())
	}
}

type failing struct {
	vulndb.Data
	panics bool
}

func (d failing) VulnFeeds(context.Context) ([]vulndb.Feed, error) {
	if d.panics {
		panic("bug")
	}
	return nil, errors.New("no database")
}

// What could be solved by trying again is not marked as done.
func TestRecheckErrors(t *testing.T) {
	f := setup(t, nil)
	b, err := encode(model.New())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := f.svc.rematch(context.Background(), failing{}, b, nil); err == nil || errors.Is(err, errUnreadable) {
		t.Errorf("database: %v", err)
	}
	if _, _, _, err := f.svc.rematch(context.Background(), failing{panics: true}, b, nil); !errors.Is(err, errUnreadable) {
		t.Errorf("panic: %v", err)
	}
}

func TestKeepFindings(t *testing.T) {
	imports := []model.VulnImport{{Path: "example.com/x", Symbols: []string{"F"}}}
	other := []model.VulnImport{{Path: "example.com/x", Symbols: []string{"G"}}}
	build := func(affects ...model.Affected) *model.Scan {
		s := model.New()
		s.Components = []*model.Component{{ID: "main", Type: model.TypeApplication, Ecosystem: "golang", Locations: []string{"bin"}},
			{ID: "x", Ecosystem: "golang", Locations: []string{"bin"}}, {ID: "mod", Ecosystem: "golang", Locations: []string{"go.mod"}}}
		for i, a := range affects {
			s.Vulnerabilities = append(s.Vulnerabilities, &model.Vulnerability{ID: string(rune('A' + i)), Severity: model.SeverityHigh, Affects: []model.Affected{a}})
		}
		return s
	}
	absent := &model.Assessment{Status: model.StatusNotAffected, Source: "go-reachability"}
	old := build(model.Affected{Component: "x", Imports: imports, Assessment: absent}, model.Affected{Component: "x", Imports: imports, Linked: []string{"F"}},
		model.Affected{Component: "x", Imports: imports, Assessment: absent}, model.Affected{Component: "x", Imports: imports, Assessment: &model.Assessment{Source: vex.SourcePrefix + "d"}})
	fresh := func() *model.Scan {
		return build(model.Affected{Component: "x", Imports: imports}, model.Affected{Component: "x", Imports: imports}, model.Affected{Component: "x", Imports: other},
			model.Affected{Component: "x", Imports: imports}, model.Affected{Component: "x", Imports: imports}, model.Affected{Component: "mod", Imports: imports})
	}
	s := fresh()
	// It was known with another name.
	s.Vulnerabilities[0].ID, s.Vulnerabilities[0].Aliases = "CVE-1", []string{"A"}
	keepFindings(old, s)
	at := func(s *model.Scan, i int) model.Affected { return s.Vulnerabilities[i].Affects[0] }
	if at(s, 0).Assessment != absent || !reflect.DeepEqual(at(s, 1).Linked, []string{"F"}) {
		t.Errorf("not kept: %+v, %+v", at(s, 0), at(s, 1))
	}
	if at(s, 2).Assessment != nil || at(s, 3).Assessment != nil {
		t.Errorf("kept what is about other functions, or said by a document: %+v, %+v", at(s, 2), at(s, 3))
	}
	// Those with other functions, and the new one: not that of the go.mod, where nobody looks.
	warned := func(s *model.Scan) {
		t.Helper()
		if w := s.Metadata.Warnings; len(w) != 1 || !strings.Contains(w[0].Message, "functions of 2 of them") {
			t.Errorf("warnings: %+v", w)
		}
	}
	warned(s)
	// The next time they are not new, but nobody has looked at them yet.
	next := fresh()
	next.Vulnerabilities = append(next.Vulnerabilities[:3:3], next.Vulnerabilities[4:]...)
	next.Vulnerabilities[0].Aliases = []string{"CVE-1"}
	keepFindings(s, next)
	warned(next)
}

func TestDiffer(t *testing.T) {
	build := func(severity string, unchecked ...string) *model.Scan {
		s := model.New()
		s.Metadata.VulnDB = &model.VulnDB{Unchecked: unchecked}
		s.Components = []*model.Component{{ID: "x", Scope: model.ScopeExcluded}}
		s.Vulnerabilities = []*model.Vulnerability{{ID: "A", Severity: severity, Affects: []model.Affected{{Component: "x"}}}}
		return s
	}
	base := build(model.SeverityLow)
	if differ(base, build(model.SeverityLow)) {
		t.Error("the same")
	}
	if !differ(base, build(model.SeverityHigh)) {
		t.Error("severity")
	}
	if !differ(build(model.SeverityLow, "npm"), base) {
		t.Error("an ecosystem now has data")
	}
	if !differ(&model.Scan{}, base) {
		t.Error("the vulnerabilities had not been looked for")
	}
}
