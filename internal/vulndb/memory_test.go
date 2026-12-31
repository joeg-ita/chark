package vulndb_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/model"
)

// Without a database the result is that of a server with the same sources.
func TestOnceLikeTheDatabase(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	full := srv.Updater(t, st)
	full.Sources.NVD, full.Sources.EUVD = "", ""
	if err := full.Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	purls := []string{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:golang/golang.org/x/net@v0.10.0", "pkg:pypi/django@3.2.0", "pkg:composer/phpseclib/phpseclib@v3.0.18", "pkg:gem/rexml@3.2.6",
		"pkg:swift/github.com/Vapor/jwt-kit@5.7.0", "pkg:deb/debian/openssl@3.0.1?distro=debian-12", "pkg:deb/debian/openssl@3.0.1?distro=debian-99", "pkg:conan/openssl@3.0.1", "pkg:deb/devuan/openssl@1"}
	now := time.Now()
	want, got := scan(purls...), scan(purls...)
	match(t, st, now, want)
	u := srv.Updater(t, nil)
	u.Now = func() time.Time { return now }
	if err := u.Once(ctx, got); err != nil {
		t.Fatal(err)
	}
	if len(got.Vulnerabilities) < 5 || !slices.ContainsFunc(got.Vulnerabilities, func(v *model.Vulnerability) bool { return v.EPSS != nil && v.Exploited != nil }) {
		t.Errorf("%d vulnerabilities", len(got.Vulnerabilities))
	}
	ids := func(s *model.Scan) (out []string) {
		s.Normalize() // the matcher leaves the order to the engine, that does this after it
		for _, v := range s.Vulnerabilities {
			out = append(out, fmt.Sprintf("%s %s %v %v %d", v.ID, v.Severity, v.Exploited != nil, v.EPSS != nil, len(v.Affects)))
		}
		return out
	}
	if a, b := ids(want), ids(got); !slices.Equal(a, b) {
		t.Errorf("with a database:\n%s\nwithout:\n%s", strings.Join(a, "\n"), strings.Join(b, "\n"))
	}
	if a, b := want.Metadata.VulnDB.Unchecked, got.Metadata.VulnDB.Unchecked; !slices.Equal(a, b) || !slices.Contains(b, "conan") || !slices.Contains(b, "devuan") {
		t.Errorf("not checked: %v, %v", a, b)
	}
}

// Only what the scan needs is asked for, and what does not answer is declared.
func TestOnceAsksForLittle(t *testing.T) {
	t.Parallel()
	srv := vulntest.New(t)
	u := srv.Updater(t, nil)
	if err := u.Once(ctx, scan()); err != nil || len(srv.Asked) != 0 {
		t.Errorf("nothing to compare: %v, %v", err, srv.Asked)
	}
	srv.Fail["/PyPI/all.zip"] = 404
	s := scan("pkg:pypi/django@3.2.0", "pkg:cargo/rustls@0.22.3")
	if err := u.Once(ctx, s); err != nil {
		t.Fatal(err)
	}
	if len(s.Vulnerabilities) != 1 || !slices.Equal(s.Metadata.VulnDB.Unchecked, []string{"pypi"}) {
		t.Errorf("%+v, %d vulnerabilities", s.Metadata.VulnDB, len(s.Vulnerabilities))
	}
	srv.Lock()
	for path := range srv.Asked {
		if !slices.Contains([]string{"/PyPI/all.zip", "/crates.io/all.zip", "/kev.json", "/epss.csv.gz"}, path) {
			t.Errorf("asked for %s", path)
		}
	}
	srv.Unlock()
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if err := u.Once(stopped, scan("pkg:pypi/django@3.2.0")); err == nil {
		t.Error("an interrupted download is not an error")
	}
}
