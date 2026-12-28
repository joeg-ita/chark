package engine_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/app"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/engine"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func pomProps(g, a, v string) []byte {
	return []byte("groupId=" + g + "\nartifactId=" + a + "\nversion=" + v + "\n")
}

// testEAR builds app.ear → web.war → WEB-INF/lib/{log4j-core.jar, fat.jar (shading guava)}.
func testEAR() []byte {
	log4j := plugintest.Zip(map[string][]byte{
		"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties": pomProps("org.apache.logging.log4j", "log4j-core", "2.14.1"),
		"org/apache/logging/log4j/core/Logger.class":                        []byte("\xca\xfe\xba\xbe"),
	})
	fat := plugintest.Zip(map[string][]byte{
		"META-INF/maven/com.example/fat/pom.properties":        pomProps("com.example", "fat", "1.0"),
		"META-INF/maven/com.google.guava/guava/pom.properties": pomProps("com.google.guava", "guava", "31.1-jre"),
	})
	war := plugintest.Zip(map[string][]byte{
		"META-INF/maven/com.example/web/pom.properties": pomProps("com.example", "web", "1.0"),
		"WEB-INF/lib/log4j-core-2.14.1.jar":             log4j,
		"WEB-INF/lib/fat-1.0.jar":                       fat,
	})
	return plugintest.Zip(map[string][]byte{
		"META-INF/application.xml": []byte("<application/>"),
		"web.war":                  war,
	})
}

func run(t *testing.T, target string, mutate func(*config.Scan)) *model.Scan {
	t.Helper()
	cfg := config.Default()
	if mutate != nil {
		mutate(&cfg.Scan)
	}
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg, app.Selection{}, slog.Default()); err != nil {
		t.Fatal(err)
	}
	s, err := app.NewEngine(reg, cfg, slog.Default()).Run(context.Background(), engine.Options{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func byName(s *model.Scan) map[string]*model.Component {
	m := map[string]*model.Component{}
	for _, c := range s.Components {
		m[c.Name] = c
	}
	return m
}

func hasRel(s *model.Scan, from, to, typ string) bool {
	return slices.Contains(s.Relationships, model.Relationship{From: from, To: to, Type: typ})
}

func TestNestedEAR(t *testing.T) {
	ear := writeFile(t, t.TempDir(), "app.ear", testEAR())
	s := run(t, ear, nil)
	m := byName(s)
	for _, n := range []string{"app", "web", "log4j-core", "fat", "guava"} {
		if m[n] == nil {
			t.Fatalf("%s not found; components: %v", n, names(s))
		}
	}
	if loc := m["log4j-core"].Locations[0]; loc != "app.ear!/web.war!/WEB-INF/lib/log4j-core-2.14.1.jar" {
		t.Errorf("log4j location = %q", loc)
	}
	checks := [][2]string{{"root", "app"}, {"app", "web"}, {"web", "log4j-core"}, {"web", "fat"}, {"fat", "guava"}}
	for _, c := range checks {
		from := engine.RootID
		if c[0] != "root" {
			from = m[c[0]].ID
		}
		if !hasRel(s, from, m[c[1]].ID, model.RelContains) {
			t.Errorf("missing %s contains %s; relationships: %v", c[0], c[1], s.Relationships)
		}
	}
	if s.Metadata.Stats.Archives != 4 || s.Metadata.Target.Hashes["SHA-256"] == "" {
		t.Errorf("stats %+v, hashes %v", s.Metadata.Stats, s.Metadata.Target.Hashes)
	}
	if len(s.Metadata.Warnings) > 0 {
		t.Errorf("warnings: %v", s.Metadata.Warnings)
	}
}

func TestDeterministic(t *testing.T) {
	ear := writeFile(t, t.TempDir(), "app.ear", testEAR())
	a, b := run(t, ear, nil), run(t, ear, func(c *config.Scan) { c.Parallelism = 1 })
	if !slices.Equal(ids(a), ids(b)) || !slices.Equal(a.Relationships, b.Relationships) {
		t.Errorf("two scans differ:\n%v\n%v", ids(a), ids(b))
	}
}

func TestMaxDepth(t *testing.T) {
	ear := writeFile(t, t.TempDir(), "app.ear", testEAR())
	s := run(t, ear, func(c *config.Scan) { c.MaxDepth = 1 })
	m := byName(s)
	if m["web"] == nil || m["log4j-core"] != nil {
		t.Errorf("with max_depth 1 the war is cataloged but not opened: %v", names(s))
	}
	if !warned(s, "max_depth") {
		t.Errorf("no max_depth warning: %v", s.Metadata.Warnings)
	}
}

func TestMaxTotalBytes(t *testing.T) {
	ear := writeFile(t, t.TempDir(), "app.ear", testEAR())
	s := run(t, ear, func(c *config.Scan) { c.MaxTotalBytes = 100 })
	if byName(s)["log4j-core"] != nil {
		t.Error("nested archives read beyond max_total_bytes")
	}
	if !warned(s, "max_total_bytes") {
		t.Errorf("no max_total_bytes warning: %v", s.Metadata.Warnings)
	}
}

func TestDirectoryExcludeAndManifests(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "requirements.txt", []byte("django==4.2.7\n"))
	writeFile(t, dir, "vendor/requirements.txt", []byte("flask==2.0.0\n"))
	writeFile(t, dir, ".git/requirements.txt", []byte("evil==1.0\n"))
	writeFile(t, dir, "build/libs/app-1.0.jar", plugintest.Zip(map[string][]byte{
		"META-INF/maven/com.example/app/pom.properties": pomProps("com.example", "app", "1.0"),
	}))
	s := run(t, dir, func(c *config.Scan) { c.Exclude = append(c.Exclude, "vendor/**") })
	m := byName(s)
	if m["django"] == nil || m["app"] == nil {
		t.Errorf("components: %v", names(s))
	}
	if m["flask"] != nil || m["evil"] != nil {
		t.Errorf("excluded paths visited: %v", names(s))
	}
	if s.Metadata.Target.Source != "dir" || s.Metadata.Target.Name != filepath.Base(dir) {
		t.Errorf("target = %+v", s.Metadata.Target)
	}
}

// An empty inventory of the cryptography must not look like a program without it.
func TestSourcesNotAnalyzed(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "requirements.txt", []byte("django==4.2.7\n"))
	if s := run(t, dir, nil); len(s.Metadata.Warnings) != 0 {
		t.Errorf("no source code, but %+v", s.Metadata.Warnings)
	}
	writeFile(t, dir, "app/a.py", []byte("import hashlib\nhashlib.md5()\n"))
	writeFile(t, dir, "web.zip", plugintest.Zip(map[string][]byte{"a.js": []byte("require('crypto').randomBytes(1)"), "a.css": []byte("1")}))
	if s := run(t, dir, nil); len(s.Metadata.Warnings) != 0 || len(s.CryptoAssets) != 1 || s.CryptoAssets[0].Name != "MD5" || s.CryptoAssets[0].Evidence[0].Location != "app/a.py" {
		t.Errorf("analyzed code: %+v %+v", s.CryptoAssets, s.Metadata.Warnings)
	}
	writeFile(t, dir, "app/tests/b.py", []byte("import hashlib\nhashlib.sha1()\n"))
	writeFile(t, dir, "vendor/c.PY", []byte("import hashlib\nhashlib.sha1()\n"))
	writeFile(t, dir, "skipped/d.dart", []byte("1"))
	writeFile(t, dir, "ios.zip", plugintest.Zip(map[string][]byte{"a.swift": []byte("1"), "b.swift": []byte("1")}))
	s := run(t, dir, func(c *config.Scan) { c.Exclude = append(c.Exclude, "skipped/**") })
	if w := s.Metadata.Warnings; len(w) != 1 || !strings.HasSuffix(w[0].Message, "without rules: Python (1), Swift (2)") || len(s.CryptoAssets) != 1 {
		t.Errorf("warnings: %+v, assets %+v", w, s.CryptoAssets)
	}
}

func TestTarGzWithWheel(t *testing.T) {
	wheel := plugintest.Zip(map[string][]byte{
		"requests-2.31.0.dist-info/METADATA": []byte("Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n"),
	})
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte, typ byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(data)), Mode: 0o644, Typeflag: typ}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	add("./dist/requests-2.31.0-py3-none-any.whl", wheel, tar.TypeReg)
	add("../../etc/evil-requirements.txt", []byte("evil==1\n"), tar.TypeReg)
	if err := tw.WriteHeader(&tar.Header{Name: "link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink}); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	p := writeFile(t, t.TempDir(), "release.tar.gz", buf.Bytes())
	s := run(t, p, nil)
	m := byName(s)
	if c := m["requests"]; c == nil || c.Locations[0] != "release.tar.gz!/dist/requests-2.31.0-py3-none-any.whl!/requests-2.31.0.dist-info/METADATA" {
		t.Errorf("requests = %+v; components %v", c, names(s))
	}
	if m["evil"] != nil {
		t.Error("an entry outside the archive root was extracted")
	}
}

func TestZipWithUnsafeNames(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range []string{"../../evil/requirements.txt", "ok/requirements.txt"} {
		w, _ := zw.Create(n)
		w.Write([]byte("pkg==1.0\n"))
	}
	zw.Close()
	p := writeFile(t, t.TempDir(), "bundle.zip", buf.Bytes())
	s := run(t, p, nil)
	for _, c := range s.Components {
		for _, l := range c.Locations {
			if strings.Contains(l, "..") {
				t.Errorf("unsafe location %q", l)
			}
		}
	}
}

func TestUnknownSource(t *testing.T) {
	cfg := config.Default()
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg, app.Selection{}, slog.Default()); err != nil {
		t.Fatal(err)
	}
	_, err := app.NewEngine(reg, cfg, slog.Default()).Run(context.Background(), engine.Options{Target: "/does/not/exist"})
	if err == nil || !strings.Contains(err.Error(), "no active source") {
		t.Errorf("err = %v", err)
	}
}

func TestCancelled(t *testing.T) {
	ear := writeFile(t, t.TempDir(), "app.ear", testEAR())
	cfg := config.Default()
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg, app.Selection{}, slog.Default()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := app.NewEngine(reg, cfg, slog.Default()).Run(ctx, engine.Options{Target: ear}); err == nil {
		t.Error("cancelled scan returned no error")
	}
}

func names(s *model.Scan) []string {
	var out []string
	for _, c := range s.Components {
		out = append(out, c.Name)
	}
	return out
}

func ids(s *model.Scan) []string {
	var out []string
	for _, c := range s.Components {
		out = append(out, c.ID)
	}
	return out
}

func warned(s *model.Scan, sub string) bool {
	for _, w := range s.Metadata.Warnings {
		if strings.Contains(w.Message, sub) {
			return true
		}
	}
	return false
}

// The server scans files in temporary directories: their paths must not be in the result.
func TestReportedTarget(t *testing.T) {
	target := writeFile(t, t.TempDir(), "x/a.tgz", nil)
	cfg := config.Default()
	reg := app.NewPlugins()
	if err := app.Activate(reg, cfg, app.Selection{}, slog.Default()); err != nil {
		t.Fatal(err)
	}
	s, err := app.NewEngine(reg, cfg, slog.Default()).Run(context.Background(),
		engine.Options{Target: filepath.Dir(target), Name: "demo", Input: "https://h/demo", TempDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if m := s.Metadata.Target; m.Name != "demo" || m.Input != "https://h/demo" || byName(s)["demo"] == nil {
		t.Errorf("target = %+v", m)
	}
}

// The jars that Spring Boot makes executable begin with a script.
func TestExecutableJar(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.jar", append([]byte("#!/bin/bash\nexec java -jar \"$0\"\nexit 0\n"), testEAR()...))
	writeFile(t, dir, "script.jar", []byte("#!/bin/sh\necho no\n"))
	s := run(t, dir, nil)
	if byName(s)["log4j-core"] == nil {
		t.Errorf("components: %v", names(s))
	}
	if !slices.ContainsFunc(s.Metadata.Warnings, func(w model.Warning) bool { return w.Location == "script.jar" }) {
		t.Errorf("warnings: %v", s.Metadata.Warnings)
	}
}
