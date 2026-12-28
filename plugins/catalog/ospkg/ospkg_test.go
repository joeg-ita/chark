package ospkg

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func catalogOf(t *testing.T, p string, content []byte, others map[string]string) (*model.Partial, error) {
	t.Helper()
	pl, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := pl.(plugin.Cataloger)
	tree := map[string][]byte{}
	for n, b := range others {
		tree[n] = []byte(b)
	}
	in := plugintest.NewInput(p, content, tree).WithLocation("img.tar!/" + p)
	if !c.Match(in.File()) {
		t.Fatalf("%s not matched", p)
	}
	return c.Catalog(context.Background(), in)
}

func purls(p *model.Partial) []string {
	var out []string
	for _, c := range p.Components {
		out = append(out, c.PURL)
	}
	return out
}

const debian = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n"

func TestDeb(t *testing.T) {
	t.Parallel()
	status := `Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.11-1~deb12u2
Description: libraries
 Package: not-a-field

Package: removed
Status: deinstall ok config-files
Version: 1

Package: login
Status: install ok installed
Architecture: amd64
Source: shadow (1:4.13)
Version: 1:4.13+dfsg1-1+b1

Package: bash
Status: hold ok installed
Architecture: amd64
Source: bash
Version: 5.2.15-2+b2
`
	p, err := catalogOf(t, "rootfs/var/lib/dpkg/status", []byte(status), map[string]string{"rootfs/etc/os-release": debian,
		"rootfs/var/lib/dpkg/info/libssl3:amd64.list": "/.\n/usr/lib/x86_64-linux-gnu/libssl.so.3\n", "rootfs/var/lib/dpkg/info/bash.list": "/bin/bash\n"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl",
		"pkg:deb/debian/login@1:4.13%2Bdfsg1-1%2Bb1?arch=amd64&distro=debian-12&upstream=shadow%401:4.13",
		"pkg:deb/debian/bash@5.2.15-2%2Bb2?arch=amd64&distro=debian-12",
	}
	got := purls(p)
	if !slices.Equal(got, want) {
		t.Errorf("packages:\n%s", strings.Join(got, "\n"))
	}
	files := slices.Sorted(maps.Keys(p.Files))
	if !slices.Equal(files, []string{"img.tar!/rootfs/bin/bash", "img.tar!/rootfs/usr/bin/bash", "img.tar!/rootfs/usr/lib/x86_64-linux-gnu/libssl.so.3"}) || p.Files[files[2]] != p.Components[0].ID {
		t.Errorf("files %v", p.Files)
	}
}

func TestDistroless(t *testing.T) {
	t.Parallel()
	p, err := catalogOf(t, "var/lib/dpkg/status.d/base", []byte("Package: base-files\nVersion: 12.4\nArchitecture: amd64\n"),
		map[string]string{"usr/lib/os-release": debian, "var/lib/dpkg/status.d/base.md5sums": "d41d8cd98f00b204e9800998ecf8427e  usr/share/base\n"})
	if err != nil || len(p.Components) != 1 || p.Components[0].PURL != "pkg:deb/debian/base-files@12.4?arch=amd64&distro=debian-12" || p.Files["img.tar!/usr/share/base"] == "" {
		t.Errorf("%v %v %v", purls(p), p.Files, err)
	}
}

func TestApk(t *testing.T) {
	t.Parallel()
	db := "P:libcrypto3\nV:3.3.1-r0\nA:x86_64\nL:Apache-2.0\no:openssl\nF:lib\nR:libcrypto.so.3\nZ:Q1\n\nP:busybox\nV:1.36.1-r29\nA:x86_64\no:busybox\n\nP:broken\n\n"
	p, err := catalogOf(t, "lib/apk/db/installed", []byte(db), map[string]string{"etc/os-release": "ID=alpine\nVERSION_ID=3.20.1\n"})
	if err != nil {
		t.Fatal(err)
	}
	if got := purls(p); !slices.Equal(got, []string{"pkg:apk/alpine/libcrypto3@3.3.1-r0?arch=x86_64&distro=alpine-3.20.1&upstream=openssl", "pkg:apk/alpine/busybox@1.36.1-r29?arch=x86_64&distro=alpine-3.20.1"}) {
		t.Errorf("packages %v", got)
	}
	if !slices.Equal(p.Components[0].Licenses, []string{"Apache-2.0"}) || p.Files["img.tar!/lib/libcrypto.so.3"] != p.Components[0].ID || p.Files["img.tar!/usr/lib/libcrypto.so.3"] == "" {
		t.Errorf("%+v %v", p.Components[0], p.Files)
	}
}

func TestRPM(t *testing.T) {
	t.Parallel()
	f, err := os.Open("../../../internal/rpmdb/testdata/rpmdb.sqlite.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	p, err := catalogOf(t, "var/lib/rpm/rpmdb.sqlite", b, map[string]string{"etc/os-release": "ID=\"rhel\"\nVERSION_ID=\"8.9\"\n"})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]*model.Component{}
	for _, c := range p.Components {
		by[c.Name] = c
	}
	if c := by["openssl-libs"]; c == nil || c.Version != "1:1.1.1k-12.el8_9" || c.PURL != "pkg:rpm/redhat/openssl-libs@1.1.1k-12.el8_9?arch=x86_64&distro=rhel-8.9&epoch=1&upstream=openssl-1.1.1k-12.el8_9.src.rpm" {
		t.Errorf("openssl-libs %+v", c)
	}
	if c := by["perl-App-cpanminus"]; c == nil || !strings.Contains(c.PURL, "modularity=perl-App-cpanminus") {
		t.Errorf("module %+v", c)
	}
	if _, err := catalogOf(t, "var/lib/rpm/Packages", bytes.Repeat([]byte("x"), 5000), nil); err == nil {
		t.Error("a damaged database was accepted")
	}
}

func TestSystem(t *testing.T) {
	t.Parallel()
	p, err := catalogOf(t, "usr/lib/os-release", []byte(debian), map[string]string{"usr/lib/os-release": debian, "etc/os-release": debian})
	if err != nil || len(p.Components) != 1 {
		t.Fatal(p, err)
	}
	if c := p.Components[0]; c.Type != model.TypeOS || c.Name != "debian" || c.Version != "12" || c.Properties["prettyName"] == "" {
		t.Errorf("system %+v", c)
	}
	// The same file with two names is one system.
	if p, err := catalogOf(t, "etc/os-release", []byte(debian), map[string]string{"usr/lib/os-release": debian, "etc/os-release": debian}); err != nil || len(p.Components) != 0 {
		t.Errorf("second name: %+v %v", p, err)
	}
	pl, _ := Factory(nil, nil)
	for _, n := range []string{"dpkg/status", "xetc/os-release", "var/lib/dpkg/status.d/base.md5sums", "Packages"} {
		if pl.(plugin.Cataloger).Match(plugin.FileInfo{Path: n, Size: 1}) {
			t.Errorf("%s matched", n)
		}
	}
	if _, err := Factory(map[string]any{"x": 1}, nil); err == nil {
		t.Error("unknown option accepted")
	}
}
