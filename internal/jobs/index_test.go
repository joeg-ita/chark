package jobs

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/model"
)

func TestIndexOf(t *testing.T) {
	s := model.New()
	s.Metadata.Target.Root = "root"
	s.Metadata.VulnDB = &model.VulnDB{}
	s.Components = []*model.Component{{ID: "root", Name: "app"}, {ID: "none"},
		{ID: "a", Ecosystem: "maven", Group: "g", Name: "x", Version: "1", Scope: model.ScopeExcluded}, {ID: "b", Ecosystem: "maven", Group: "g", Name: "x", Version: "1", PURL: "pkg:maven/g/x@1"},
		{ID: "bad", Ecosystem: "npm", Name: strings.Repeat("é", 400) + "\x00", Version: "1\x00\xff", Scope: model.ScopeExcluded}}
	no := &model.Assessment{Status: model.StatusNotAffected}
	s.Vulnerabilities = []*model.Vulnerability{
		{ID: "CVE-1", Aliases: []string{"GHSA-a"}, Severity: "high", Exploited: &model.Exploited{}, Affects: []model.Affected{{Component: "a", Assessment: no, Fixed: []string{"2"}}, {Component: "b"}, {Component: "gone"}}},
		{ID: "CVE-2", Severity: "low", Affects: []model.Affected{{Component: "a", Assessment: no}, {Component: "b", Assessment: no}}}}
	got := indexOf(s)
	if !got.Readable || got.Unchecked || got.Format != IndexFormat || len(got.Components) != 2 || len(got.Vulnerabilities) != 2 {
		t.Fatalf("%+v", got)
	}
	if want := (store.IndexedComponent{Ecosystem: "maven", Name: "g:x", Short: "x", Version: "1", PURL: "pkg:maven/g/x@1"}); got.Components[0] != want {
		t.Errorf("%+v", got.Components[0])
	}
	if c := got.Components[1]; c.Name != strings.Repeat("é", 250) || c.Version != "1" || !c.Development {
		t.Errorf("%+v", c)
	}
	if want := (store.IndexedVulnerability{ID: "CVE-1", Names: []string{"cve-1", "ghsa-a"}, Ecosystem: "maven", Component: "g:x", Version: "1", Severity: "high", Exploited: true, Fixed: []string{"2"}}); !reflect.DeepEqual(got.Vulnerabilities[0], want) {
		t.Errorf("%+v", got.Vulnerabilities[0])
	}
	if v := got.Vulnerabilities[1]; v.Status != model.StatusNotAffected {
		t.Errorf("no copy is affected: %+v", v)
	}
	s.Metadata.VulnDB.Unchecked = []string{"npm"}
	if !indexOf(s).Unchecked || !indexOf(model.New()).Unchecked {
		t.Error("what was not checked")
	}
}

// The service indexes by itself, and a result that cannot be read does not stop it.
func TestIndexLoop(t *testing.T) {
	f := setup(t, nil)
	f.svc.Sweep = time.Hour // the end of the scan wakes it
	ctx := context.Background()
	x, err := f.st.CreateTarget(ctx, store.Target{ProjectID: f.project.ID, Slug: "broken", Name: "B", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.CreateScan(ctx, store.Scan{ProjectID: f.project.ID, TargetID: x.ID, CreatedByKind: "user", CreatedAt: time.Now(), Name: "x", Kind: store.KindFile, Upload: "x"}, store.Quota{Queue: 10}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.ClaimScan(ctx, "l", time.Now().Add(time.Minute), time.Now(), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.st.FinishScan(ctx, "l", store.ScanOutcome{Status: store.Succeeded, Result: []byte("not gzip")}, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.start(f.svc)
	f.finished(f.upload(store.KindDirectory, "app", targz(t, map[string]string{"requirements.txt": "Django==3.2.0\n"}), "{}").ID, store.Succeeded)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		c, err := f.st.SearchCoverage(ctx, store.Scope{All: true}, IndexFormat)
		if err != nil {
			t.Fatal(err)
		}
		if c == (store.Coverage{Targets: 2, NotIndexed: 1, Unchecked: 1}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%+v\n%s", c, f.log.String())
		}
	}
	if ms, err := f.st.SearchComponents(ctx, store.Scope{All: true}, store.ComponentQuery{Name: "django"}, nil, 10); err != nil || len(ms) != 1 || ms[0].Target != "demo" {
		t.Errorf("%+v, %v", ms, err)
	}
}
