// Package vulntest serves a small copy of the public vulnerability databases, made of real
// records that were shortened.
package vulntest

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/vulndb"
)

//go:embed osv
var records embed.FS

// Records of the NVD about libraries of C and C++, one for each line.
//
//go:embed nvd.jsonl
var libraries string

// Records of the NVD: one with everything, one rejected and one without a rating.
const (
	nvd     = `{"resultsPerPage":1,"format":"NVD_CVE","version":"2.0","vulnerabilities":[%s]}`
	nvd2021 = `{"cve":{"id":"CVE-2021-35042","vulnStatus":"Modified","metrics":{"ssvcV203":[{"source":"x"}],
		"cvssMetricV31":[{"type":"Secondary","cvssData":{"vectorString":"CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}},{"type":"Primary","cvssData":{"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}],
		"cvssMetricV2":[{"type":"Primary","cvssData":{"vectorString":"AV:N/AC:L/Au:N/C:P/I:P/A:P"}}]},
		"weaknesses":[{"description":[{"value":"CWE-89"}]},{"description":[{"value":"NVD-CWE-Other"},{"value":"CWE-89"}]}]}},
		{"cve":{"id":"CVE-2021-1","vulnStatus":"Rejected","weaknesses":[{"description":[{"value":"CWE-1"}]}]}},
		{"cve":{"id":"CVE-2021-2","vulnStatus":"Received","metrics":{},"weaknesses":[]}}`
)

// Date of the feeds.
var Date = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

// Server of the feeds. The fields can be changed under Lock.
type Server struct {
	sync.Mutex
	URL   string
	Files map[string][]byte // by path
	Fail  map[string]int    // status to answer with
	Asked map[string]int    // requests received
	Sent  map[string]int    // answers with content
}

// New starts a server with every feed.
func New(t testing.TB) *Server {
	t.Helper()
	s := &Server{Files: map[string][]byte{}, Fail: map[string]int{}, Asked: map[string]int{}, Sent: map[string]int{}}
	for _, eco := range vulndb.Ecosystems {
		files := map[string][]byte{}
		paths, err := fs.Glob(records, "osv/"+eco+"/*.json")
		if err != nil || len(paths) == 0 {
			t.Fatalf("no records for %s: %v", eco, err)
		}
		for _, p := range paths {
			b, err := records.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			files[p[strings.LastIndex(p, "/")+1:]] = b
		}
		s.Files["/"+eco+"/all.zip"] = Zip(t, files)
	}
	s.Files["/php.zip"] = Zip(t, community(t, "security-advisories-master/"))
	s.Files["/ruby.zip"] = Zip(t, community(t, "ruby-advisory-db-master/"))
	s.Files["/kev.json"] = []byte(`{"dateReleased":"2026-12-19T12:00:00.5Z","vulnerabilities":[
		{"cveID":"CVE-2021-44228","dateAdded":"2021-12-10","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known"},
		{"cveID":"CVE-2022-22965","dateAdded":"2022-04-04","dueDate":"2022-04-25","knownRansomwareCampaignUse":"Unknown"}]}`)
	s.Files["/epss.csv.gz"] = Gzip(t, "#model_version:v2026.06.15,score_date:2026-12-20T00:00:00Z\ncve,epss,percentile\nCVE-2021-44228,0.99999,1\nCVE-2021-35042,0.44,0.98\n")
	s.Files["/euvd.csv"] = []byte("euvd_id,cve_id\nEUVD-2021-34768,CVE-2021-44228\nEUVD-2026-1,\n")
	for y := 2002; y <= time.Now().UTC().Year(); y++ {
		all := fmt.Sprintf(`{"cve":{"id":"CVE-%d-0","vulnStatus":"Analyzed","weaknesses":[{"description":[{"value":"CWE-1"}]}]}}`, y)
		if y == 2021 {
			all = nvd2021
		}
		for _, l := range strings.Split(strings.TrimSpace(libraries), "\n") {
			if strings.Contains(l, fmt.Sprintf(`"id": "CVE-%d-`, y)) {
				all += "," + l
			}
		}
		s.Files[fmt.Sprintf("/nvdcve-2.0-%d.json.gz", y)] = Gzip(t, fmt.Sprintf(nvd, all))
	}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	s.URL = ts.URL
	return s
}

// ServeHTTP implements http.Handler. The ETag is the size of the file.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Lock()
	defer s.Unlock()
	s.Asked[r.URL.Path]++
	b, ok := s.Files[r.URL.Path]
	tag := strconv.Quote(strconv.Itoa(len(b)))
	switch {
	case s.Fail[r.URL.Path] != 0:
		http.Error(w, "broken", s.Fail[r.URL.Path])
	case !ok:
		http.NotFound(w, r)
	case r.Header.Get("If-None-Match") == tag:
		w.WriteHeader(http.StatusNotModified)
	default:
		s.Sent[r.URL.Path]++
		w.Header().Set("ETag", tag)
		w.Header().Set("Last-Modified", Date.Format(http.TimeFormat))
		_, _ = w.Write(b)
	}
}

// Config is the vulndb section of chark-server.yml for this server.
func (s *Server) Config() string {
	return "vulndb: {osv_url: '" + s.URL + "', kev_url: '" + s.URL + "/kev.json', epss_url: '" + s.URL + "/epss.csv.gz', nvd_url: '" + s.URL + "', euvd_url: '" + s.URL + "/euvd.csv', friendsofphp_url: '" + s.URL + "/php.zip', rubysec_url: '" + s.URL + "/ruby.zip'}\n"
}

// Updater loads every feed of this server.
func (s *Server) Updater(t testing.TB, db vulndb.DB) *vulndb.Updater {
	return &vulndb.Updater{DB: db, Dir: t.TempDir(), Logger: slog.New(slog.DiscardHandler), Client: vulndb.NewClient(), Pause: time.Millisecond, Now: time.Now,
		Sources: vulndb.Sources{OSV: s.URL, KEV: s.URL + "/kev.json", EPSS: s.URL + "/epss.csv.gz", NVD: s.URL, EUVD: s.URL + "/euvd.csv", FriendsOfPHP: s.URL + "/php.zip", RubySec: s.URL + "/ruby.zip", Ecosystems: slices.Sorted(maps.Keys(vulndb.Ecosystems))}}
}

//go:embed community
var communities embed.FS

// community returns the files of a repository, by their names in its archive.
func community(t testing.TB, root string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{root + "README.md": []byte("x")}
	err := fs.WalkDir(communities, "community/"+strings.TrimSuffix(root, "/"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := communities.ReadFile(p)
		files[strings.TrimPrefix(p, "community/")] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// Zip returns an archive with the files.
func Zip(t testing.TB, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range slices.Sorted(maps.Keys(files)) {
		w, err := zw.Create(n)
		if err == nil {
			_, err = w.Write(files[n])
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Gzip compresses a text.
func Gzip(t testing.TB, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
