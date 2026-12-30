package vulndb_test

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/vulndb"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/model"
)

var ctx = context.Background()

func scan(purls ...string) *model.Scan {
	s := model.New()
	s.Metadata.Target.Root = "root"
	s.Components = []*model.Component{{ID: "root", Type: model.TypeApplication, Name: "app"}}
	for i, p := range purls {
		eco, _, _ := strings.Cut(strings.TrimPrefix(p, "pkg:"), "/")
		s.Components = append(s.Components, &model.Component{ID: fmt.Sprintf("c%d", i), Type: model.TypeLibrary, Ecosystem: eco, PURL: p})
	}
	return s
}

func match(t *testing.T, db vulndb.Data, now time.Time, s *model.Scan) map[string]*model.Vulnerability {
	t.Helper()
	if err := (&vulndb.Matcher{DB: db, Now: func() time.Time { return now }}).Match(ctx, s); err != nil {
		t.Fatal(err)
	}
	out := map[string]*model.Vulnerability{}
	for _, v := range s.Vulnerabilities {
		out[v.ID] = v
	}
	return out
}

func TestMatch(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	if err := srv.Updater(t, st).Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	s := scan(
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1", "pkg:maven/org.springframework/spring-beans@5.3.17",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar",
		"pkg:golang/golang.org/x/net@v0.10.0", "pkg:golang/stdlib@1.20.0", "pkg:golang/github.com/Masterminds/goutils@v1.1.0",
		"pkg:pypi/django@3.2.0", "pkg:npm/lodash@4.17.15", "pkg:maven/log4j-core@2.14.1", "pkg:pypi/django", "pkg:deb/devuan/openssl@1", "pkg:golang/golang.org/x/net@devel",
		"pkg:nuget/Newtonsoft.Json@12.0.3", "pkg:nuget/Newtonsoft.Json@13.0.1", "pkg:composer/phpseclib/phpseclib@v3.0.18", "pkg:cargo/rustls@0.22.3", "pkg:cargo/rustls@0.22.4", "pkg:gem/rexml@3.2.6?platform=java",
		"pkg:hex/plug@1.3.1", "pkg:hex/plug@1.3.2", "pkg:swift/github.com/Vapor/jwt-kit@5.7.0", "pkg:swift/github.com/vapor/jwt-kit@5.8.0", "pkg:swift/github.com/vapor/jwt-kit@3.0.0")
	got := match(t, st, time.Now(), s)

	log4j := got["CVE-2021-44228"]
	if log4j == nil {
		t.Fatalf("log4shell not found in %v", got)
	}
	if log4j.Severity != model.SeverityCritical || !slices.Contains(log4j.Aliases, "GHSA-jfh8-c2jp-5v3q") || log4j.CVSS[0].Score != 10 || len(log4j.CWEs) == 0 || log4j.Published == nil ||
		log4j.Exploited == nil || !log4j.Exploited.Ransomware || log4j.EPSS == nil || log4j.EPSS.Score != 0.99999 || log4j.URL != "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q" {
		t.Errorf("log4shell: %+v", log4j)
	}
	if len(log4j.Affects) != 2 || log4j.Affects[0].Component != "c0" || log4j.Affects[1].Component != "c3" || !slices.Equal(log4j.Affects[0].Fixed, []string{"2.15.0"}) {
		t.Errorf("affected: %+v", log4j.Affects)
	}
	if v := got["CVE-2022-22965"]; v == nil || v.Affects[0].Component != "c2" || v.Exploited == nil || v.Exploited.Ransomware || v.EPSS != nil {
		t.Errorf("spring4shell: %+v", v)
	}
	// The same vulnerability from GitHub and from Go, in two packages.
	if v := got["CVE-2023-39325"]; v == nil || len(v.Affects) != 2 || v.Affects[0].Component != "c4" || v.Affects[1].Component != "c5" || len(v.Affects[0].Advisories) != 2 || v.Severity != model.SeverityHigh {
		t.Errorf("HTTP/2: %+v", v)
	}
	if v := got["CVE-2023-39325"]; v != nil && (len(v.Affects[0].Imports) != 1 || v.Affects[0].Imports[0].Path != "golang.org/x/net/http2" || v.Affects[1].Imports[0].Path != "net/http" ||
		!slices.Contains(v.Affects[0].Imports[0].Symbols, "Server.ServeConn")) {
		t.Errorf("vulnerable functions: %+v", v.Affects)
	}
	for _, id := range []string{"CVE-2021-4238", "CVE-2021-35042", "CVE-2021-23337"} {
		if got[id] == nil {
			t.Errorf("%s not found", id)
		}
	}
	for id, want := range map[string]model.Affected{"CVE-2024-21907": {Component: "c13", Fixed: []string{"13.0.1"}}, "CVE-2023-27560": {Component: "c15", Fixed: []string{"3.0.19"}},
		"CVE-2024-32650": {Component: "c16", Fixed: []string{"0.22.4"}}, "CVE-2024-35176": {Component: "c18", Fixed: []string{"3.2.7"}},
		"CVE-2017-1000052": {Component: "c19", Fixed: []string{"1.3.2"}}, "CVE-2026-142551": {Component: "c21", Fixed: []string{"5.8.0"}}} {
		if v := got[id]; v == nil || len(v.Affects) != 1 || v.Affects[0].Component != want.Component || !slices.Equal(v.Affects[0].Fixed, want.Fixed) {
			t.Errorf("%s: %+v", id, v)
		}
	}
	// The CVE of the vulnerability has a European identifier too.
	if !slices.Contains(log4j.Aliases, "EUVD-2021-34768") || log4j.SeveritySource != "" {
		t.Errorf("EUVD: %+v", log4j)
	}
	text := fmt.Sprint(s.Metadata.Warnings)
	if !strings.Contains(text, "2 components were not checked") || !strings.Contains(text, "devel: this version cannot be compared with those of G") || strings.Contains(text, "no vulnerability data") ||
		!strings.Contains(text, "no source of vulnerabilities covers the ecosystem devuan") {
		t.Errorf("warnings: %s", text)
	}
	if db := s.Metadata.VulnDB; len(db.Feeds) != 25 || !slices.Equal(db.Unchecked, []string{"devuan"}) {
		t.Errorf("metadata: %+v", db)
	}

	s = scan("pkg:maven/a/b@1")
	if match(t, st, time.Now().Add(10*24*time.Hour), s); len(s.Vulnerabilities) != 0 || !strings.Contains(fmt.Sprint(s.Metadata.Warnings), "10 days ago") {
		t.Errorf("old data: %+v", s.Metadata.Warnings)
	}
}

// A database that was never loaded must be told apart from no vulnerabilities.
func TestMatchWithoutData(t *testing.T) {
	t.Parallel()
	st := pgtest.Store(t)
	s := scan("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
	match(t, st, time.Now(), s)
	if !slices.Equal(s.Metadata.VulnDB.Unchecked, []string{"kev", "maven"}) || len(s.Metadata.Warnings) != 1 {
		t.Errorf("%+v %+v", s.Metadata.VulnDB, s.Metadata.Warnings)
	}
	st.Close()
	if err := (&vulndb.Matcher{DB: st, Now: time.Now}).Match(ctx, s); err == nil {
		t.Error("the error of the database was lost")
	}
}

// memory is a database that can fail.
type memory struct {
	vulndb.DB
	feeds                []vulndb.Feed
	records              []vulndb.Record
	advisories, exploits error
}

func (m memory) VulnFeeds(context.Context) ([]vulndb.Feed, error) { return m.feeds, nil }
func (m memory) Advisories(context.Context, string, []string) ([]vulndb.Record, error) {
	return m.records, m.advisories
}
func (m memory) Exploits(context.Context, []string) ([]vulndb.Exploit, error) {
	return []vulndb.Exploit{{CVE: "CVE-2", Score: &model.EPSS{Score: 0.2}}, {CVE: "CVE-1", Score: &model.EPSS{Score: 0.5}}}, m.exploits
}

func TestMerge(t *testing.T) {
	db := memory{feeds: []vulndb.Feed{{Name: "npm", CheckedAt: time.Now()}}, records: []vulndb.Record{
		{Key: "a", Data: []byte(`{"id":"GHSA-1","aliases":["CVE-2"],"summary":"one","severity":"low","ranges":[[{"introduced":"0"},{"fixed":"2.0.0"}]]}`)},
		{Key: "a", Data: []byte(`{"id":"OTHER-1","aliases":["GHSA-1","CVE-1"],"severity":"high","ranges":[[{"introduced":"0"},{"fixed":"1.10.0"}],[{"introduced":"1.0.0"},{"fixed":"2.0"}]]}`)},
		{Key: "a", Data: []byte(`{"id":"SOLO","versions":["1.0.0"]}`)},
		{Key: "a", Data: []byte(`{"id":"GO-1","aliases":["CVE-9"],"unmapped":true,"ranges":[[{"introduced":"0"}]]}`)},
		{Key: "a", Data: []byte(`{"id":"GHSA-9","aliases":["CVE-9"],"ranges":[[{"introduced":"0"},{"fixed":"0.9.0"}]]}`)},
		{Key: "a", Data: []byte(`{"id":"GO-2","unmapped":true,"ranges":[[{"introduced":"0"}]]}`)},
	}}
	got := match(t, db, time.Now(), scan("pkg:npm/a@1.0.0"))
	v := got["CVE-1"]
	if len(got) != 4 || v == nil || got["SOLO"] == nil || got["SOLO"].Severity != model.SeverityUnknown || got["GO-2"] == nil {
		t.Fatalf("%v", got)
	}
	if !slices.Equal(v.Aliases, []string{"GHSA-1", "OTHER-1"}) || v.Severity != model.SeverityHigh || v.EPSS.Score != 0.5 ||
		!slices.Equal(v.Affects[0].Fixed, []string{"1.10.0", "2.0"}) {
		t.Errorf("%+v", v)
	}
	// Two CVEs are two vulnerabilities, also if an advisory links them.
	if v := got["CVE-2"]; v == nil || !slices.Equal(v.Aliases, []string{"GHSA-1"}) || v.Severity != model.SeverityLow || v.Summary != "one" || v.EPSS.Score != 0.2 {
		t.Errorf("%+v", v)
	}

	broken := errors.New("broken")
	for _, change := range []func(*memory){
		func(m *memory) { m.advisories = broken },
		func(m *memory) { m.exploits = broken },
		func(m *memory) { m.records = []vulndb.Record{{Key: "a", Data: []byte("x")}} },
	} {
		m := db
		change(&m)
		if err := (&vulndb.Matcher{DB: m, Now: time.Now}).Match(ctx, scan("pkg:npm/a@1.0.0")); err == nil {
			t.Error("error lost")
		}
	}
}

// An advisory about two CVEs gives two vulnerabilities, each with what is about it.
func TestManyCVEs(t *testing.T) {
	db := memory{feeds: []vulndb.Feed{{Name: "npm", CheckedAt: time.Now()}}, records: []vulndb.Record{
		{Key: "a", Data: []byte(`{"id":"GHSA-1","aliases":["CVE-1","CVE-2"],"severity":"high","ranges":[[{"introduced":"0"}]]}`)},
		{Key: "a", Data: []byte(`{"id":"CVE-2","aliases":["GHSA-2"],"severity":"critical","ranges":[[{"introduced":"0"}]]}`)},
		{Key: "a", Data: []byte(`{"id":"X-1","aliases":["GHSA-2"],"ranges":[[{"introduced":"0"}]]}`)},
		{Key: "a", Data: []byte(`{"id":"X-2","aliases":["X-1"],"ranges":[[{"introduced":"0"}]]}`)},
	}}
	got := match(t, db, time.Now(), scan("pkg:npm/a@1.0.0"))
	one, two := got["CVE-1"], got["CVE-2"]
	if len(got) != 2 || one == nil || two == nil {
		t.Fatalf("%v", got)
	}
	if !slices.Contains(one.Aliases, "GHSA-1") || slices.Contains(one.Aliases, "CVE-2") || one.Severity != model.SeverityHigh || one.URL != "https://osv.dev/vulnerability/GHSA-1" {
		t.Errorf("%+v", one)
	}
	if !slices.Contains(two.Aliases, "GHSA-1") || !slices.Contains(two.Aliases, "X-1") || slices.Contains(two.Aliases, "CVE-1") || two.Severity != model.SeverityCritical ||
		!slices.Equal(two.Affects[0].Advisories, []string{"CVE-2", "GHSA-1", "X-1"}) {
		t.Errorf("%+v", two)
	}
}

// What was not compared is counted, and no component is not the same as no vulnerabilities.
func TestUncheckedComponents(t *testing.T) {
	db := memory{feeds: []vulndb.Feed{{Name: "npm", CheckedAt: time.Now()}}}
	s := scan("pkg:npm/a", "pkg:npm/b", "pkg:npm/c@1.0.0")
	s.Components[2].Scope = model.ScopeExcluded
	match(t, db, time.Now(), s)
	if d := s.Metadata.VulnDB; d.UncheckedComponents != 1 || d.NoneChecked || !strings.Contains(fmt.Sprint(s.Metadata.Warnings), "2 components were not checked") ||
		!strings.Contains(fmt.Sprint(s.Metadata.Warnings), "(1 of them are only for development or tests)") {
		t.Errorf("%+v %+v", d, s.Metadata.Warnings)
	}
	s = scan()
	if match(t, db, time.Now(), s); !s.Metadata.VulnDB.NoneChecked {
		t.Error("nothing was compared")
	}
	// The project itself is not a package that someone published with a name of someone else.
	db.records = []vulndb.Record{{Key: "a", Data: []byte(`{"id":"MAL-1","ranges":[[{"introduced":"0"}]]}`)}, {Key: "a", Data: []byte(`{"id":"GHSA-1","ranges":[[{"introduced":"0"}]]}`)}}
	s = scan("pkg:npm/a@1.0.0", "pkg:npm/a@1.0.0")
	s.Components[1].Type, s.Components[1].Version, s.Components[1].Identified.Method = model.TypeApplication, "1.0.0", model.IDManifest
	got := match(t, db, time.Now(), s)
	if v := got["MAL-1"]; v == nil || len(v.Affects) != 1 || v.Affects[0].Component != "c1" {
		t.Errorf("%+v", v)
	}
	if v := got["GHSA-1"]; v == nil || len(v.Affects) != 2 {
		t.Errorf("%+v", v)
	}
	s.Components = s.Components[:2]
	if match(t, db, time.Now(), s); !s.Metadata.VulnDB.NoneChecked {
		t.Error("only the project was compared")
	}
}

// The limits that some advisories write in another form.
func TestRepairedLimits(t *testing.T) {
	for _, c := range []struct {
		purl, ranges string
		hit          bool
	}{
		{"pkg:golang/x@v9.21.0", `[{"introduced":"9.6.0b1"},{"fixed":"9.6.3"}]`, false},
		{"pkg:golang/x@v9.6.1", `[{"introduced":"9.6.0b1"},{"fixed":"9.6.3"}]`, true},
		{"pkg:golang/x@v29.9.3+incompatible", `[{"introduced":"19.03.0"},{"fixed":"29.2.0"}]`, false},
		{"pkg:cargo/x@0.90.0", `[{"introduced":"0"},{"fixed":"0.62"}]`, false},
		{"pkg:cargo/x@0.61.0", `[{"introduced":"0"},{"fixed":"0.62"}]`, true},
		{"pkg:pypi/x@2.14.0+cpu", `[{"introduced":"0"},{"last_affected":"2.6.0-NA"}]`, false},
		{"pkg:pypi/x@2.6.0", `[{"introduced":"0"},{"last_affected":"2.6.0-NA"}]`, true},
	} {
		s := scan(c.purl)
		db := memory{feeds: []vulndb.Feed{{Name: s.Components[1].Ecosystem, CheckedAt: time.Now()}}, records: []vulndb.Record{{Key: "x", Data: []byte(`{"id":"GHSA-1","ranges":[` + c.ranges + `]}`)}}}
		if got := match(t, db, time.Now(), s); len(got) == 1 != c.hit || len(s.Metadata.Warnings) != 1 { // one is for the KEV, or the data
			for _, w := range s.Metadata.Warnings {
				if strings.Contains(w.Message, "cannot be compared") {
					t.Errorf("%s: %s", c.purl, w.Message)
				}
			}
			if len(got) == 1 != c.hit {
				t.Errorf("%s: %v", c.purl, got)
			}
		}
	}
	s := scan("pkg:npm/x@1.0.0")
	db := memory{feeds: []vulndb.Feed{{Name: "npm", CheckedAt: time.Now()}}, records: []vulndb.Record{{Key: "x", Data: []byte(`{"id":"GHSA-1","ranges":[[{"introduced":"0"},{"fixed":"last week"}]]}`)}}}
	match(t, db, time.Now(), s)
	if text := fmt.Sprint(s.Metadata.Warnings); !strings.Contains(text, `cannot be compared with those of GHSA-1 ("last week" is not`) {
		t.Errorf("%s", text)
	}
}

func feeds(t *testing.T, db vulndb.DB) map[string]vulndb.Feed {
	t.Helper()
	fs, err := db.VulnFeeds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]vulndb.Feed{}
	for _, f := range fs {
		out[f.Name] = f
	}
	return out
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	u := srv.Updater(t, st)
	old := filepath.Join(u.Dir, "feed-old")
	if err := errors.Join(os.WriteFile(old, nil, 0o600), os.Chtimes(old, time.Time{}, time.Now().Add(-48*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if err := u.Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(u.Dir); len(left) != 0 {
		t.Errorf("files left: %v", left)
	}
	first := feeds(t, st)
	if len(first) != len(vulndb.Ecosystems)+5+time.Now().UTC().Year()-2002+1 || first["nvd-2021"].Records != 4 || first["euvd"].Records != 1 || first["maven"].Records == 0 || !first["maven"].UpdatedAt.Equal(vulntest.Date) || first["kev"].Records != 2 || first["kev"].UpdatedAt.Day() != 19 || first["epss"].Records != 2 {
		t.Errorf("feeds: %+v", first)
	}

	// Nothing changed: asked again, not downloaded again.
	if err := u.Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if srv.Asked["/kev.json"] != 2 || srv.Sent["/kev.json"] != 1 || !feeds(t, st)["kev"].CheckedAt.After(first["kev"].CheckedAt) {
		t.Errorf("asked %v, sent %v", srv.Asked, srv.Sent)
	}
	// Checked recently: not even asked.
	if err := u.Update(ctx, time.Hour); err != nil || srv.Asked["/kev.json"] != 2 {
		t.Errorf("asked %v, %v", srv.Asked, err)
	}

	// A feed that fails keeps its data and does not stop the others.
	srv.Lock()
	srv.Files["/Maven/all.zip"] = []byte("not a zip")
	srv.Files["/PyPI/all.zip"] = vulntest.Zip(t, map[string][]byte{"a.json": []byte(`{"id":"A"}`)})
	srv.Files["/npm/all.zip"] = vulntest.Zip(t, map[string][]byte{"x.txt": nil, "bad.json": []byte("{"), "a.json": []byte(`{"id":"A","affected":[{"package":{"ecosystem":"npm","name":"a"},"versions":["1.0.0"]}]}`)})
	many := map[string][]byte{}
	for i := range 20 {
		many[fmt.Sprintf("%d.json", i)] = []byte("{")
	}
	srv.Files["/Go/all.zip"] = vulntest.Zip(t, many)
	srv.Files["/kev.json"] = []byte("{}")
	srv.Files["/epss.csv.gz"] = vulntest.Gzip(t, "cve,epss,percentile\nCVE-1,high,1\n")
	srv.Files["/euvd.csv"] = []byte("euvd_id,cve_id\n")
	delete(srv.Files, "/nvdcve-2.0-2005.json.gz")
	delete(srv.Files, fmt.Sprintf("/nvdcve-2.0-%d.json.gz", time.Now().UTC().Year())) // in January it may not be there yet
	srv.Unlock()
	err := u.Update(ctx, 0)
	for _, m := range []string{"feed maven", "feed pypi: no records", "feed golang: too many unreadable", "feed kev: the catalog is empty", "feed epss", "feed euvd", "feed nvd-2005"} {
		if err == nil || !strings.Contains(err.Error(), m) {
			t.Errorf("%v, want %q", err, m)
		}
	}
	if err != nil && strings.Contains(err.Error(), fmt.Sprint("nvd-", time.Now().UTC().Year())) {
		t.Errorf("the feed of this year is not there yet: %v", err)
	}
	now := feeds(t, st)
	if now["npm"].Records != 1 || now["maven"].Records != first["maven"].Records || now["maven"].ETag != first["maven"].ETag || now["epss"].Records != 2 {
		t.Errorf("feeds: %+v", now)
	}
	if got := match(t, st, time.Now(), scan("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:npm/a@1.0.0")); got["CVE-2021-44228"] == nil || got["CVE-2021-44228"].EPSS == nil || got["A"] == nil {
		t.Errorf("after the failures: %v", got)
	}

	for _, bad := range [][]byte{[]byte("not gzip"), vulntest.Gzip(t, ""), vulntest.Gzip(t, "a,b,c\n1,2,3\n"), vulntest.Gzip(t, "cve,epss,percentile\n")} {
		srv.Lock()
		srv.Files["/epss.csv.gz"] = bad
		srv.Unlock()
		if err := u.Update(ctx, 0); err == nil || !strings.Contains(err.Error(), "feed epss") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	srv.Lock()
	srv.Files["/kev.json"] = []byte("nope")
	srv.Unlock()
	if err := u.Update(ctx, 0); err == nil || !strings.Contains(err.Error(), "feed kev") {
		t.Errorf("not JSON: %v", err)
	}
}

func TestDownloadErrors(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	u := srv.Updater(t, st)
	u.Sources = vulndb.Sources{KEV: srv.URL + "/kev.json"}
	for status, asked := range map[int]int{404: 1, 503: 3, 429: 3} {
		srv.Lock()
		srv.Asked["/kev.json"], srv.Fail["/kev.json"] = 0, status
		srv.Unlock()
		if err := u.Update(ctx, 0); err == nil || !strings.Contains(err.Error(), fmt.Sprint(status)) || srv.Asked["/kev.json"] != asked {
			t.Errorf("%d: %v, asked %d times", status, err, srv.Asked["/kev.json"])
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	u.Client = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { cancel(); return nil, errors.New("down") })}
	u.Pause = time.Hour
	u.Sources.KEV = "http://user:s3cret@mirror.invalid/kev.json"
	if err := u.Update(canceled, 0); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("canceled: %v", err)
	}
	u.Pause = 0
	u.Client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: readCloser{iotest.ErrReader(errors.New("cut"))}, Request: r}, nil
	})}
	if err := u.Update(ctx, 0); err == nil || !strings.Contains(err.Error(), "cut") {
		t.Errorf("interrupted: %v", err)
	}
	u.Sources.KEV = "http://[broken"
	if err := u.Update(ctx, 0); err == nil {
		t.Error("broken URL accepted")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	u.Dir = filepath.Join(file, "x")
	if err := u.Update(ctx, 0); err == nil {
		t.Error("no directory, no error")
	}
	st.Close()
	if err := u.Update(ctx, 0); err == nil {
		t.Error("no database, no error")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type readCloser struct {
	r interface{ Read([]byte) (int, error) }
}

func (r readCloser) Read(p []byte) (int, error) { return r.r.Read(p) }
func (readCloser) Close() error                 { return nil }

func TestClientRedirects(t *testing.T) {
	check := vulndb.NewClient().CheckRedirect
	req := func(u string) *http.Request { r, _ := http.NewRequest("GET", u, nil); return r }
	first := []*http.Request{req("https://a")}
	if check(req("https://b"), first) != nil || check(req("http://b"), first) == nil || check(req("https://b"), slices.Repeat(first, 5)) == nil {
		t.Error("redirects")
	}
}

type log struct {
	sync.Mutex
	strings.Builder
}

func (l *log) Write(p []byte) (int, error) { l.Lock(); defer l.Unlock(); return l.Builder.Write(p) }

func TestRun(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	u := srv.Updater(t, st)
	var out log
	u.Logger = slog.New(slog.NewTextHandler(&out, nil))
	srv.Fail["/kev.json"] = 404
	c, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { u.Run(c, 20*time.Millisecond); close(done) }()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		srv.Lock()
		n := srv.Asked["/npm/all.zip"]
		srv.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no second update")
		}
	}
	cancel()
	<-done
	if !strings.Contains(out.String(), "updating the vulnerability database") {
		t.Errorf("the failure is not in the log: %s", out.String())
	}
}

// An update that fails halfway leaves what was there.
func TestReplaceIsAtomic(t *testing.T) {
	t.Parallel()
	st := pgtest.Store(t)
	seq := func(err error, ids ...string) iter.Seq2[vulndb.Record, error] {
		return func(yield func(vulndb.Record, error) bool) {
			for _, id := range ids {
				if !yield(vulndb.Record{Key: "p", Data: []byte(`{"id":"` + id + `"}`)}, nil) {
					return
				}
			}
			if err != nil {
				yield(vulndb.Record{}, err)
			}
		}
	}
	f := &vulndb.Feed{Name: "npm", UpdatedAt: time.Now(), CheckedAt: time.Now()}
	if err := st.ReplaceRecords(ctx, f, seq(nil, "a", "b")); err != nil || f.Records != 2 {
		t.Fatal(err, f.Records)
	}
	broken := errors.New("broken")
	if err := st.ReplaceRecords(ctx, f, seq(broken, "c")); !errors.Is(err, broken) {
		t.Errorf("%v", err)
	}
	if r, err := st.Advisories(ctx, "npm", []string{"p"}); err != nil || len(r) != 2 {
		t.Errorf("%v %v", r, err)
	}
	if err := st.ReplaceScores(ctx, f, nil); err == nil {
		t.Error("exploits of npm accepted")
	}
}
