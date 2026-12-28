package vulndb_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/pkg/model"
)

func TestDistributions(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	if err := srv.Updater(t, st).Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	const cve = "CVE-2024-2511"
	for purl, want := range map[string]struct{ id, advisory, fixed string }{
		"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?distro=debian-12&upstream=openssl":                              {cve, "DEBIAN-" + cve, "3.0.14-1~deb12u1"},
		"pkg:deb/debian/libssl3@3.0.14-1~deb12u1?distro=debian-12&upstream=openssl":                              {},
		"pkg:deb/debian/libssl3@9?distro=debian-12&upstream=openssl%403.0.11-1":                                  {cve, "DEBIAN-" + cve, "3.0.14-1~deb12u1"},
		"pkg:deb/debian/tar@1.34%2Bdfsg-1.2?distro=debian-12":                                                    {"CVE-2005-2541", "DEBIAN-CVE-2005-2541", ""},
		"pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.10?distro=ubuntu-22.04&upstream=openssl":                          {cve, "UBUNTU-" + cve, "3.0.2-0ubuntu1.17"},
		"pkg:apk/alpine/libcrypto3@3.2.1-r1?distro=alpine-3.20.1&upstream=openssl":                               {cve, "ALPINE-" + cve, "3.2.1-r2"},
		"pkg:apk/wolfi/rabbitmq-messaging-topology-operator@1.19.0-r4?distro=wolfi-20230201":                     {"CVE-2026-34986", "CGA-2222-46jc-4hmg", "1.19.0-r5"},
		"pkg:rpm/redhat/openssl-libs@3.0.7-24.el9?distro=rhel-9.3&epoch=1&upstream=openssl-3.0.7-24.el9.src.rpm": {cve, "RHSA-2024:9333", "1:3.2.2-6.el9_5"},
		"pkg:rpm/redhat/openssl-libs@3.2.2-6.el9_5?distro=rhel-9.5&epoch=1":                                      {},
		"pkg:rpm/rocky/openssl@3.0.7-24.el9?distro=rocky-9.3&epoch=1":                                            {cve, "RLSA-2024:9333", "1:3.2.2-6.el9_5.1"},
		"pkg:rpm/almalinux/openssl-libs@3.0.7-24.el9?distro=almalinux-9.3&epoch=1":                               {cve, "ALSA-2024:9333", "1:3.2.2-6.el9_5"},
	} {
		s := scan(purl)
		got := match(t, st, time.Now(), s)
		if len(s.Metadata.VulnDB.Unchecked) > 0 {
			t.Errorf("%s: unchecked %v", purl, s.Metadata.VulnDB.Unchecked)
		}
		if want.id == "" {
			if len(got) > 0 {
				t.Errorf("%s: %v", purl, got)
			}
			continue
		}
		v := got[want.id]
		if v == nil {
			t.Errorf("%s: %s not found in %v", purl, want.id, got)
			continue
		}
		a := v.Affects[0]
		if !slices.Equal(a.Advisories, []string{want.advisory}) || strings.Join(a.Fixed, ",") != want.fixed || v.URL != "https://osv.dev/vulnerability/"+want.advisory {
			t.Errorf("%s: %+v %s", purl, a, v.URL)
		}
	}

	// An advisory about four vulnerabilities gives four of them, without its severity.
	got := match(t, st, time.Now(), scan("pkg:rpm/redhat/openssl-libs@3.0.7-24.el9?distro=rhel-9&epoch=1"))
	if len(got) != 4 || got[cve] == nil || got[cve].Severity == model.SeverityMedium {
		t.Errorf("one advisory: %+v", got)
	}
	if v := match(t, st, time.Now(), scan("pkg:deb/debian/tar@1.34?distro=debian-12"))["CVE-2005-2541"]; v == nil || v.Severity != model.SeverityLow || v.Summary == "" {
		t.Errorf("unimportant: %+v", v)
	}
	if v := match(t, st, time.Now(), scan("pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=ubuntu-22.04"))[cve]; v == nil || v.Severity != model.SeverityLow {
		t.Errorf("severity of Ubuntu: %+v", v)
	}
}

func TestDistributionsNotCovered(t *testing.T) {
	t.Parallel()
	st, srv := pgtest.Store(t), vulntest.New(t)
	if err := srv.Updater(t, st).Update(ctx, 0); err != nil {
		t.Fatal(err)
	}
	s := scan("pkg:deb/debian/openssl@1?distro=debian-99", "pkg:deb/debian/tar@1?distro=debian-12", "pkg:apk/alpine/openssl@1.0-r0?distro=alpine-3.21.0_alpha20240807",
		"pkg:rpm/redhat/nodejs@1-1?distro=rhel-8.9&modularity=nodejs%3A18", "pkg:deb/ubuntu/openssl@1?distro=ubuntu-14.04", "pkg:rpm/fedora/openssl@1-1?distro=fedora-40", "pkg:deb/x@1")
	// What a package installed is checked with the package.
	s.Components = append(s.Components, &model.Component{ID: "inner", Type: model.TypeLibrary, PURL: "pkg:pypi/django@3.2.0", Properties: map[string]string{model.PropInstalledBy: "c1"}})
	got := match(t, st, time.Now(), s)
	if len(got) != 1 || got["CVE-2005-2541"] == nil {
		t.Errorf("found %v", got)
	}
	unchecked := slices.Clone(s.Metadata.VulnDB.Unchecked)
	slices.Sort(unchecked)
	if want := []string{"alpine edge", "deb", "debian 99", "fedora", "redhat-modules", "ubuntu 14.04"}; !slices.Equal(unchecked, want) {
		t.Errorf("unchecked %q", unchecked)
	}
	if text := fmt.Sprint(s.Metadata.Warnings); !strings.Contains(text, "no vulnerability data for debian 99: its packages were not checked") {
		t.Errorf("warnings %s", text)
	}
}
