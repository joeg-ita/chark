package vulndb_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/vulndb"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/model"
)

func TestMatchNative(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	u := srv.Updater(t, st)
	if err := u.Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	all := []string{"pkg:conan/openssl@1.1.1j", "pkg:conan/openssl@1.1.1k", "pkg:vcpkg/zlib@1.2.12?triplet=x64-linux", "pkg:vcpkg/liblzma@5.6.1", "pkg:conan/xz_utils@5.4.5", "pkg:conan/libxml2@2.13.8"}
	s := scan(all...)
	got := match(t, st, time.Now(), s)
	for id, want := range map[string]model.Affected{"CVE-2021-3449": {Component: "c0", Fixed: []string{"1.1.1k"}}, "CVE-2022-37434": {Component: "c2"}, "CVE-2024-3094": {Component: "c3"}} {
		v := got[id]
		if v == nil || len(v.Affects) != 1 || v.Affects[0].Component != want.Component || !slices.Equal(v.Affects[0].Fixed, want.Fixed) {
			t.Errorf("%s: %+v", id, v)
			continue
		}
		if v.URL != "https://nvd.nist.gov/vuln/detail/"+id || v.SeveritySource != "nvd" || v.Severity == model.SeverityUnknown || len(v.CWEs) != 1 || v.Summary == "" || v.Published == nil {
			t.Errorf("%s: %+v", id, v)
		}
	}
	if len(got) != 3 || len(s.Metadata.VulnDB.Unchecked) != 0 {
		t.Errorf("%d vulnerabilities, unchecked %v", len(got), s.Metadata.VulnDB.Unchecked)
	}
	if w := warnings(s.Metadata.Warnings); !strings.Contains(w, "libxml2 2.13.8 was not compared with these CVEs") || !strings.Contains(w, "CVE-2025-49794") || len(s.Metadata.Warnings) != 1 {
		t.Errorf("warnings: %s", w)
	}

	// The same data in the past, and before there was any.
	for at, want := range map[time.Time][]string{time.Now().Add(-24 * time.Hour): {"conan", "kev"}, time.Now().Add(time.Hour): nil} {
		s := scan("pkg:conan/openssl@1.1.1j")
		if err := (&vulndb.Matcher{DB: st.AsOf(at), Now: time.Now, AsOf: &at}).Match(ctx, s); err != nil || !slices.Equal(s.Metadata.VulnDB.Unchecked, want) || (len(s.Vulnerabilities) == 1) != (want == nil) {
			t.Errorf("as of %s: %v, %v, %d", at, err, s.Metadata.VulnDB.Unchecked, len(s.Vulnerabilities))
		}
	}

	// A package that is not in the list. A tool of the build does not stop anyone.
	s = scan("pkg:conan/unheard-of@1.0", "pkg:vcpkg/tool@2.0", "pkg:conan/openssl@cci.2020")
	s.Components[2].Scope = model.ScopeExcluded
	match(t, st, time.Now(), s)
	if w := warnings(s.Metadata.Warnings); !slices.Equal(s.Metadata.VulnDB.Unchecked, []string{"conan"}) || !strings.Contains(w, "not checked: unheard-of 1.0") || !strings.Contains(w, "not checked: tool 2.0") || !strings.Contains(w, "openssl cci.2020: this version cannot be compared") {
		t.Errorf("%v %s", s.Metadata.VulnDB.Unchecked, w)
	}
	s = scan("pkg:conan/openssl@1.1.1j")
	if match(t, st, time.Now().Add(10*24*time.Hour), s); !strings.Contains(warnings(s.Metadata.Warnings), "data for conan was last updated 10 days ago") {
		t.Errorf("old data: %+v", s.Metadata.Warnings)
	}

	// The same in a server without the Internet.
	var snapshot bytes.Buffer
	if err := st.ReadVulns(ctx, func(r vulndb.Reader) error { _, _, err := vulndb.Export(ctx, r, &snapshot, time.Now()); return err }); err != nil {
		t.Fatal(err)
	}
	offline := pgtest.Store(t)
	if _, _, err := vulndb.Import(ctx, offline, &snapshot, false); err != nil {
		t.Fatal(err)
	}
	s = scan(all...)
	if got := match(t, offline, time.Now(), s); len(got) != 3 || len(s.Metadata.VulnDB.Unchecked) != 0 {
		t.Errorf("imported: %d, %v", len(got), s.Metadata.VulnDB.Unchecked)
	}
}

// The data loaded by a version of chark with another list of products says nothing about the
// new ones, even if the source has not changed.
func TestNativeAfterUpgrade(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	u := srv.Updater(t, st)
	u.Sources.Ecosystems, u.Sources.KEV, u.Sources.EPSS, u.Sources.EUVD = nil, "", "", ""
	if err := u.Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	unchecked := func() []string {
		s := scan("pkg:conan/openssl@1.1.1j")
		match(t, st, time.Now(), s)
		return slices.DeleteFunc(s.Metadata.VulnDB.Unchecked, func(u string) bool { return u == vulndb.KEV })
	}
	path := "/nvdcve-2.0-2021.json.gz"
	replace := func(data string) {
		t.Helper()
		f := &vulndb.Feed{Name: "nvd-2021", ETag: fmt.Sprintf("%q", fmt.Sprint(len(srv.Files[path]))), UpdatedAt: time.Now(), CheckedAt: time.Now()}
		if err := st.ReplaceRecords(ctx, f, func(yield func(vulndb.Record, error) bool) {
			yield(vulndb.Record{Key: "products", Data: []byte(data)}, nil)
		}); err != nil {
			t.Fatal(err)
		}
	}
	if got := unchecked(); len(got) != 0 {
		t.Fatalf("unchecked %v", got)
	}
	sent := srv.Sent[path]
	if err := u.Update(ctx, time.Hour); err != nil || srv.Sent[path] != sent {
		t.Fatalf("downloaded again: %v", err)
	}
	replace(`{"feed":"nvd-2021","products":{"openssl":"another"}}`)
	if got := unchecked(); !slices.Equal(got, []string{"conan"}) {
		t.Errorf("another list of products: unchecked %v", got)
	}
	// Neither the ETag nor the recent check avoid the download.
	if err := u.Update(ctx, time.Hour); err != nil || srv.Sent[path] != sent+1 {
		t.Errorf("not downloaded again: %v", err)
	}
	if got := unchecked(); len(got) != 0 {
		t.Errorf("after the update: unchecked %v", got)
	}
	replace(`[]`)
	if err := (&vulndb.Matcher{DB: st, Now: time.Now}).Match(ctx, scan("pkg:conan/openssl@1.1.1j")); err == nil {
		t.Error("damaged record accepted")
	}
	if err := u.Update(ctx, 0); err == nil {
		t.Error("damaged record accepted by the update")
	}
}
