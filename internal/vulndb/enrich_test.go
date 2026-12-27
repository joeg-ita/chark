package vulndb_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/vulndb"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/model"
)

func TestNVDAndEUVD(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	u := srv.Updater(t, st)
	u.Sources = vulndb.Sources{NVD: srv.URL + "/", EUVD: srv.URL + "/euvd.csv"}
	if err := u.Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	es, err := st.Exploits(ctx, []string{"CVE-2021-35042", "CVE-2021-44228", "CVE-2021-1", "CVE-2021-2"})
	if err != nil || len(es) != 2 || !slices.Equal(es[1].EUVD, []string{"EUVD-2021-34768"}) {
		t.Fatalf("%+v, %v", es, err)
	}
	// The score of the NVD, not the one that it reports from others.
	if r := es[0].NVD; r == nil || len(r.CVSS) != 2 || r.CVSS[0].Score != 9.8 || r.CVSS[1].Version != "2.0" || !slices.Equal(r.CWEs, []string{"CWE-89"}) {
		t.Errorf("rating: %+v", r)
	}
	for _, c := range []struct {
		path string
		bad  [][]byte
	}{
		{"/euvd.csv", [][]byte{nil, []byte("a,b\n"), []byte("euvd_id,cve_id\n"), []byte("euvd_id,cve_id\nEUVD-1,CVE-1\nx\n")}},
		{"/nvdcve-2.0-2021.json.gz", [][]byte{[]byte("not gzip"), vulntest.Gzip(t, "{}"), vulntest.Gzip(t, `{"vulnerabilities":1}`), vulntest.Gzip(t, `{"vulnerabilities":[]}`),
			vulntest.Gzip(t, `{"vulnerabilities":[{"cve":{}}]}`), vulntest.Gzip(t, `{"vulnerabilities":[{"cve":{"id":"CVE-2021-9","weaknesses":[{"description":[{"value":"CWE-1"}]}]}}`)}},
	} {
		for _, b := range c.bad {
			srv.Lock()
			srv.Files[c.path] = b
			srv.Unlock()
			if err := u.Update(ctx, 0); err == nil {
				t.Errorf("%s %q accepted", c.path, b)
			}
		}
	}
	if es, err := st.Exploits(ctx, []string{"CVE-2021-35042", "CVE-2021-44228"}); err != nil || len(es) != 2 {
		t.Errorf("after the failures: %+v, %v", es, err)
	}
	if err := (&vulndb.Exploit{}).Add("npm", nil); err == nil {
		t.Error("a package is not about a CVE")
	}
}

// rated is a database where the NVD knows CVE-1.
type rated struct{ memory }

func (rated) Exploits(context.Context, []string) ([]vulndb.Exploit, error) {
	return []vulndb.Exploit{{CVE: "CVE-1", EUVD: []string{"EUVD-1"}, NVD: &vulndb.Rating{CVSS: []model.CVSS{{Version: "2.0", Vector: "v2", Score: 4}, {Version: "3.1", Vector: "v3", Score: 9.8}}, CWEs: []string{"CWE-1"}}}}, nil
}

// The NVD only fills what the advisories do not say.
func TestComplete(t *testing.T) {
	one := func(advisory string) *model.Vulnerability {
		t.Helper()
		db := rated{memory{feeds: []vulndb.Feed{{Name: "npm", CheckedAt: time.Now()}}, records: []vulndb.Record{{Key: "a", Data: []byte(advisory)}}}}
		v := match(t, db, time.Now(), scan("pkg:npm/a@1.0.0"))["CVE-1"]
		if v == nil {
			t.Fatal("not found")
		}
		return v
	}
	v := one(`{"id":"GO-1","aliases":["CVE-1"],"versions":["1.0.0"]}`)
	if v.Severity != model.SeverityCritical || v.SeveritySource != "nvd" || len(v.CVSS) != 2 || v.CVSS[0].Source != "nvd" || v.CVSS[0].Version != "3.1" || len(v.CWEs) != 1 || !slices.Equal(v.Aliases, []string{"GO-1", "EUVD-1"}) {
		t.Errorf("nothing said: %+v", v)
	}
	v = one(`{"id":"GO-1","aliases":["CVE-1"],"severity":"low","cwes":["CWE-2"],"cvss":[{"version":"3.1","vector":"x","score":2}],"versions":["1.0.0"]}`)
	if v.Severity != model.SeverityLow || v.SeveritySource != "" || len(v.CVSS) != 1 || v.CVSS[0].Source != "" || !slices.Equal(v.CWEs, []string{"CWE-2"}) {
		t.Errorf("everything said: %+v", v)
	}
}

func TestSummarize(t *testing.T) {
	d := func(day int) time.Time { return time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC) }
	got := vulndb.Summarize([]vulndb.Feed{{Name: "npm"}, {Name: "nvd-2002", Records: 1, UpdatedAt: d(5), CheckedAt: d(9)}, {Name: "nvd-2003", Records: 2, UpdatedAt: d(4), CheckedAt: d(8)}, {Name: "pypi"}})
	if len(got) != 3 || got[1] != (vulndb.Feed{Name: "nvd", Records: 3, UpdatedAt: d(4), CheckedAt: d(8)}) || got[2].Name != "pypi" {
		t.Errorf("%+v", got)
	}
}

func TestMatchAsOf(t *testing.T) {
	t.Parallel()
	st := pgtest.Store(t)
	before := time.Now()
	time.Sleep(5 * time.Millisecond)
	if err := vulntest.New(t).Updater(t, st).Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		at    time.Time
		found int
		text  string
	}{{before, 0, "no vulnerability data for the ecosystem maven"}, {time.Now(), 2, "knew on"}} {
		s := scan("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
		if err := (&vulndb.Matcher{DB: st.AsOf(c.at), Now: func() time.Time { return c.at }, AsOf: &c.at}).Match(ctx, s); err != nil {
			t.Fatal(err)
		}
		if w := s.Metadata.Warnings; len(s.Vulnerabilities) != c.found || s.Metadata.VulnDB.AsOf == nil || !strings.Contains(warnings(w), c.text) || !strings.Contains(warnings(w), "without EPSS") {
			t.Errorf("%s: %d found, %+v", c.at, len(s.Vulnerabilities), w)
		}
		for _, v := range s.Vulnerabilities {
			if v.EPSS != nil || v.ID == "CVE-2021-44228" && v.Exploited == nil {
				t.Errorf("%+v", v)
			}
		}
	}
}

func warnings(ws []model.Warning) (s string) {
	for _, w := range ws {
		s += w.Message + "\n"
	}
	return s
}
