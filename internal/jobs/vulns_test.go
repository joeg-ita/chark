package jobs

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/pqc"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/postgres"
	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/api"
	"github.com/joeg-ita/chark/pkg/model"
)

const lock = `{"name":"x","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"x","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.15","dev":true}}}`

func TestVulnerabilities(t *testing.T) {
	f := setup(t, nil)
	db := f.st.(*postgres.Store)
	f.svc.Vulns = db
	f.start(f.svc)
	files := targz(t, map[string]string{"requirements.txt": "Django==3.2.0\n", "package-lock.json": lock,
		"pom.xml": `<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>`})
	count := func() (sc store.Scan, v *api.VulnSummary) {
		t.Helper()
		sc = f.finished(f.upload(store.KindDirectory, "app", files, "{}").ID, store.Succeeded)
		if err := json.Unmarshal(sc.Vulnerabilities, &v); err != nil {
			t.Fatal(err)
		}
		return sc, v
	}
	if _, v := count(); !reflect.DeepEqual(v, &api.VulnSummary{Unchecked: []string{"kev", "maven", "npm", "pypi"}}) {
		t.Errorf("without data: %+v", v)
	}
	if err := vulntest.New(t).Updater(t, db).Update(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	// lodash is only for development: it is in the result, but not in the counts.
	sc, v := count()
	if !reflect.DeepEqual(v, &api.VulnSummary{Critical: 3, Exploited: 1}) {
		t.Errorf("counts: %+v", v)
	}
	// What was known before the update: nothing, and it says so.
	past := f.finished(f.upload(store.KindDirectory, "app", files, `{"asOf":"2026-01-01T00:00:00Z"}`).ID, store.Succeeded)
	if r := f.result(past.ID); len(r.Vulnerabilities) != 0 || r.Metadata.VulnDB.AsOf == nil || len(r.Metadata.VulnDB.Unchecked) != 4 {
		t.Errorf("as of a date: %+v", r.Metadata.VulnDB)
	}
	ids := map[string]bool{}
	for _, v := range f.result(sc.ID).Vulnerabilities {
		ids[v.ID] = true
	}
	if len(ids) != 4 || !ids["CVE-2021-44228"] || !ids["CVE-2021-23337"] {
		t.Errorf("result: %v", ids)
	}
	b, err := f.st.ScanResult(context.Background(), sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.svc.Report(context.Background(), b, nil, pqc.Context{}, "sarif"); err != nil || !strings.Contains(string(out), "CVE-2021-44228") {
		t.Errorf("SARIF: %v", err)
	}
}

func TestSummary(t *testing.T) {
	if summary(testutil.SampleScan()) != nil {
		t.Error("a scan that did not look for vulnerabilities has a summary")
	}
	s := testutil.AddVulnerabilities(testutil.SampleScan())
	for _, sev := range []string{model.SeverityHigh, model.SeverityMedium, model.SeverityLow} {
		s.Vulnerabilities = append(s.Vulnerabilities, &model.Vulnerability{Severity: sev, Affects: []model.Affected{{Component: "c-war"}}},
			&model.Vulnerability{Severity: sev, Affects: []model.Affected{{Component: "c-nopurl"}}})
	}
	dismissed := *s.Vulnerabilities[0]
	dismissed.Affects = []model.Affected{{Component: dismissed.Affects[0].Component, Assessment: &model.Assessment{Status: "not_affected"}}}
	s.Vulnerabilities = append(s.Vulnerabilities, &dismissed)
	if got := summary(s); !reflect.DeepEqual(got, &api.VulnSummary{NotAffected: 1, Critical: 1, High: 1, Medium: 1, Low: 1, Unknown: 1, Exploited: 1, Unchecked: []string{"npm"}}) {
		t.Errorf("%+v", got)
	}
}
