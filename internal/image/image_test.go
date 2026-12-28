package image

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/joeg-ita/chark/internal/egress"
	"github.com/joeg-ita/chark/internal/image/imagetest"
	"github.com/joeg-ita/chark/internal/unpack"
	"github.com/joeg-ita/chark/pkg/model"
)

var ctx = context.Background()

const limit = 10 << 20

func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			t.Errorf("%s is not a file", p)
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func save(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "image.tar")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func extract(t *testing.T, img *Image) map[string]string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "tree")
	if err := img.Extract(ctx, dir, limit); err != nil {
		t.Fatal(err)
	}
	return tree(t, dir)
}

func zstandard(t *testing.T, b []byte) []byte {
	t.Helper()
	w, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	return w.EncodeAll(b, nil)
}

func TestLayers(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		layers [][]string
		want   map[string]string
	}{
		"the highest wins":    {[][]string{{"a", "1", "b", "1"}, {"./a", "2"}}, map[string]string{"a": "2", "b": "1"}},
		"deleted":             {[][]string{{"d/a", "1", "d/b", "1"}, {"d/.wh.a", ""}}, map[string]string{"d/b": "1"}},
		"deleted directory":   {[][]string{{"d/a", "1", "d/e/b", "1", "c", "1"}, {".wh.d", ""}}, map[string]string{"c": "1"}},
		"deleted, made again": {[][]string{{"d/a", "1"}, {".wh.d", ""}, {"d/b", "3"}}, map[string]string{"d/b": "3"}},
		"both in a layer":     {[][]string{{"d/a", "1"}, {".wh.d", "", "d/b", "2"}}, map[string]string{"d/b": "2"}},
		"opaque":              {[][]string{{"d/a", "1", "c", "1"}, {"d/", "", "d/b", "2", "d/.wh..wh..opq", ""}}, map[string]string{"d/b": "2", "c": "1"}},
		"all opaque":          {[][]string{{"d/a", "1"}, {".wh..wh..opq", "", "b", "2"}}, map[string]string{"b": "2"}},
		"directory to file":   {[][]string{{"d/a", "1"}, {"d", "2"}}, map[string]string{"d": "2"}},
		"file to directory":   {[][]string{{"d", "1"}, {"d/a", "2"}}, map[string]string{"d/a": "2"}},
		"to a link":           {[][]string{{"d/a", "1"}, {"d", "-> /etc"}}, map[string]string{}},
		"file, directory again": {[][]string{{"d/a", "1"}, {"d", "2"}, {"d/b", "3"}},
			map[string]string{"d/b": "3"}},
		"twice in a layer": {[][]string{{"a", "1", "a", "2"}}, map[string]string{"a": "2"}},
		"outside":          {[][]string{{"../../x", "1", "/etc/y", "2", "l", "-> ../..", "a/../../z", "3"}}, map[string]string{"etc/y": "2"}},
	} {
		t.Run(name, func(t *testing.T) {
			img := &Image{}
			var layers [][]byte
			for i, l := range c.layers {
				b := imagetest.Tar(t, l...)
				switch i % 3 {
				case 1:
					b = imagetest.Gzip(t, b)
				case 2:
					b = zstandard(t, b)
				}
				layers = append(layers, b)
			}
			img, ok, err := Open(ctx, save(t, imagetest.Docker(t, "shop:1", layers...)), "", t.TempDir(), limit)
			if err != nil || !ok {
				t.Fatal(ok, err)
			}
			defer img.Close()
			if got := extract(t, img); !maps.Equal(got, c.want) {
				t.Errorf("files %v, want %v", got, c.want)
			}
			if name == "outside" && !strings.Contains(strings.Join(img.Warnings, ""), "not read: 2") {
				t.Errorf("warnings %q", img.Warnings)
			}
		})
	}
}

func TestOpen(t *testing.T) {
	t.Parallel()
	b := imagetest.Blobs{}
	amd := b.Image(t, "amd64", imagetest.Gzip(t, imagetest.Tar(t, "arch", "amd64")))
	arm := b.Image(t, "arm64", imagetest.Tar(t, "arch", "arm64"))
	index := b.Index(t, "linux/amd64", string(amd), "linux/arm64/v8", string(arm), "unknown/unknown", string(amd))
	many := b.Layout(t, b.Index(t, "", string(index)))
	for platform, want := range map[string]string{"": "amd64", "linux/arm64": "arm64", "linux/arm64/v8": "arm64"} {
		img, ok, err := Open(ctx, save(t, imagetest.Gzip(t, many)), platform, t.TempDir(), limit)
		if err != nil || !ok {
			t.Fatal(platform, ok, err)
		}
		if got := extract(t, img); got["arch"] != want || img.Platform != "linux/"+want {
			t.Errorf("%q: %v %s", platform, got, img.Platform)
		}
		if want == "amd64" && img.Digest != imagetest.Digest(amd) {
			t.Errorf("digest %s", img.Digest)
		}
		if err := img.Close(); err != nil {
			t.Error(err)
		}
	}
	missing := imagetest.Blobs{}
	missing.Image(t, "amd64")
	for name, c := range map[string]struct {
		content  []byte
		platform string
		image    bool
		err      error
	}{
		"platform":           {many, "linux/s390x", true, ErrPlatform},
		"two without a name": {b.Layout(t, b.Index(t, "", string(amd), "", string(arm))), "", true, ErrMany},
		"missing blob":       {missing.Layout(t, b.Index(t, "", string(amd))), "", true, ErrInvalid},
		"too large":          {imagetest.Gzip(t, imagetest.Docker(t, "a", make([]byte, limit+1))), "", true, unpack.ErrTooLarge},
		"bad index":          {imagetest.Tar(t, "oci-layout", "{}", "index.json", "["), "", true, ErrInvalid},
		"old version":        {imagetest.Tar(t, "oci-layout", "{}", "index.json", `{"schemaVersion":1}`), "", true, ErrInvalid},
		"bad digest":         {imagetest.Tar(t, "oci-layout", "{}", "index.json", `{"schemaVersion":2,"manifests":[{"digest":"sha256:../../x"}]}`), "", true, ErrInvalid},
		"two images":         {imagetest.Tar(t, "manifest.json", `[{"Config":"a"},{"Config":"b"}]`), "", true, ErrMany},
		"missing layer":      {imagetest.Tar(t, "a", "{}", "manifest.json", `[{"Config":"a","Layers":["b"]}]`), "", true, ErrInvalid},
		"bad configuration":  {imagetest.Tar(t, "a", "x", "manifest.json", `[{"Config":"a"}]`), "", true, ErrInvalid},
		"link to itself":     {imagetest.Tar(t, "a", "-> a", "manifest.json", `[{"Config":"a"}]`), "", true, ErrInvalid},
		"no layout":          {imagetest.Tar(t, "oci-layout", "{}"), "", false, nil},
		"another tar":        {imagetest.Tar(t, "go.mod", "module x"), "", false, nil},
		"another manifest":   {imagetest.Tar(t, "manifest.json", `{"name":"x"}`), "", false, nil},
		"another gzip":       {imagetest.Gzip(t, imagetest.Tar(t, "go.mod", "module x")), "", false, nil},
		"not a gzip":         {[]byte{0x1f, 0x8b, 1}, "", false, nil},
		"text":               {[]byte("hello"), "", false, nil},
		"empty":              {nil, "", false, nil},
	} {
		tmp := t.TempDir()
		img, ok, err := Open(ctx, save(t, c.content), c.platform, tmp, limit)
		if img != nil || ok != c.image || !errors.Is(err, c.err) {
			t.Errorf("%s: %v, %v, %v", name, img, ok, err)
		}
		if es, _ := os.ReadDir(tmp); c.err != nil && errors.Is(err, unpack.ErrTooLarge) && len(es) > 0 {
			t.Errorf("%s: files left", name)
		}
	}
	if _, _, err := Open(ctx, filepath.Join(t.TempDir(), "x"), "", "", 1); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	stop, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := Open(stop, save(t, many), "", "", limit); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

func TestExtractLimits(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		layers [][]byte
		err    error
	}{
		"written":     {[][]byte{imagetest.Gzip(t, imagetest.Tar(t, "a", strings.Repeat("x", 3000)))}, unpack.ErrTooLarge},
		"not written": {[][]byte{imagetest.Gzip(t, imagetest.Tar(t, "a", strings.Repeat("x", 4<<20))), imagetest.Tar(t, "a", "2")}, unpack.ErrTooLarge},
	} {
		img, _, err := Open(ctx, save(t, imagetest.Docker(t, "a", c.layers...)), "", t.TempDir(), limit)
		if err != nil {
			t.Fatal(err)
		}
		if err := img.Extract(ctx, filepath.Join(t.TempDir(), "tree"), 2000); !errors.Is(err, c.err) || !strings.Contains(err.Error(), "layer 1") {
			t.Errorf("%s: %v", name, err)
		}
		stop, cancel := context.WithCancel(ctx)
		cancel()
		if err := img.Extract(stop, filepath.Join(t.TempDir(), "tree"), limit); err != context.Canceled {
			t.Errorf("%s, canceled: %v", name, err)
		}
		img.Close()
	}
	img, _, err := Open(ctx, save(t, imagetest.Docker(t, "a", []byte("this is not a tar"))), "", t.TempDir(), limit)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	if err := img.Extract(ctx, filepath.Join(t.TempDir(), "tree"), limit); err == nil {
		t.Error("a layer that is not a tar")
	}
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	b := imagetest.Blobs{}
	m := b.Image(t, "amd64")
	img, _, err := Open(ctx, save(t, b.Layout(t, b.Index(t, "linux/amd64", string(m)))), "", t.TempDir(), limit)
	if err != nil {
		t.Fatal(err)
	}
	defer img.Close()
	img.Ref, img.Warnings = "ghcr.io/acme/shop:1.2", []string{"careful"}
	s := model.New()
	img.Describe(s) // without a root
	s = model.New()
	s.Metadata.Target.Root = "root"
	s.Components = []*model.Component{{ID: "root"}}
	img.Describe(s)
	root := s.Components[0]
	if root.Type != model.TypeContainer || root.Version != "1.2" || root.PURL != "pkg:oci/shop@"+imagetest.Digest(m)+"?repository_url=ghcr.io%2Facme%2Fshop&tag=1.2" ||
		root.Properties["image.revision"] != "abc123" || root.Properties["image.created"] != "2026-12-01T10:00:00Z" || root.Properties["image.platform"] != "linux/amd64" {
		t.Errorf("root %+v", root)
	}
	if s.Metadata.Target.Source != "image" || len(s.Metadata.Warnings) != 1 {
		t.Errorf("metadata %+v", s.Metadata)
	}
	for _, v := range root.Properties {
		if strings.Contains(v, "hunter2") {
			t.Error("the environment of the image is in the result")
		}
	}
}

func TestParseRef(t *testing.T) {
	t.Parallel()
	digest := "sha256:" + strings.Repeat("a", 64)
	for in, want := range map[string]string{
		"alpine":                              "docker.io/library/alpine:latest",
		"acme/shop:1":                         "docker.io/acme/shop:1",
		"index.docker.io/library/alpine:3":    "docker.io/library/alpine:3",
		"localhost/x":                         "localhost/x:latest",
		"registry.example:5000/a/b__c:V1.2-x": "registry.example:5000/a/b__c:V1.2-x",
		"ghcr.io/a/b@" + digest:               "ghcr.io/a/b@" + digest,
		"ghcr.io/a/b:1@" + digest:             "ghcr.io/a/b:1@" + digest,
	} {
		if r, err := ParseRef(in); err != nil || r.String() != want {
			t.Errorf("%s: %s, %v", in, r, err)
		}
	}
	for _, in := range []string{"", "A", "a:", "a:b c", "a@sha256:1", "../x", "a//b", "a/../b", "https://a/b", "u:p@ghcr.io/a", "ghcr.io/", "a?b", "ghcr.io:x/a", strings.Repeat("a", 1001), strings.Repeat("a", 300)} {
		if r, err := ParseRef(in); !errors.Is(err, ErrRef) {
			t.Errorf("%.50q accepted: %v", in, r)
		}
	}
	if n := (Ref{Repository: "a/b", Tag: "1"}).Name(); n != "b:1" {
		t.Error(n)
	}
}

func fetcher(r *imagetest.Registry, change func(*Config)) *Fetcher {
	c := Config{Enabled: true, PrivateHosts: []string{"127.0.0.1"}, MaxSize: 1 << 20, RootCAs: r.Pool}
	if change != nil {
		change(&c)
	}
	return NewFetcher(c)
}

func TestFetch(t *testing.T) {
	t.Parallel()
	for _, auth := range []string{"", "bearer", "basic"} {
		r := imagetest.New(t)
		r.Auth = auth
		same := imagetest.Gzip(t, imagetest.Tar(t, "a", "1"))
		amd := r.Blobs.Image(t, "amd64", same, imagetest.Tar(t, "b", "2"), same, imagetest.Tar(t, "c", "3"), imagetest.Tar(t, "d", "4"))
		arm := r.Blobs.Image(t, "arm64", same)
		r.Tags["acme/shop:1"] = r.Blobs.Index(t, "linux/amd64", string(amd), "linux/arm64", string(arm))
		ref := r.Host + "/acme/shop:1"
		f := fetcher(r, nil)
		cred := &Credential{"ada", imagetest.Token}
		img, err := f.Fetch(ctx, ref, "", cred, filepath.Join(t.TempDir(), "i"))
		if err != nil {
			t.Fatal(auth, err)
		}
		if got := extract(t, img); !maps.Equal(got, map[string]string{"a": "1", "b": "2", "c": "3", "d": "4"}) || img.Digest != imagetest.Digest(amd) || img.Ref != ref {
			t.Errorf("%s: %v, %+v", auth, got, img)
		}
		if err := img.Close(); err != nil {
			t.Error(err)
		}
		if img, err := f.Fetch(ctx, r.Host+"/acme/shop@"+imagetest.Digest(arm), "", cred, filepath.Join(t.TempDir(), "i")); err != nil || img.Platform != "linux/arm64" {
			t.Errorf("%s, by digest: %v", auth, err)
		}
		r.Logins = nil
		for _, c := range []*Credential{nil, {"ada", "wrong"}} {
			if _, err := f.Fetch(ctx, ref, "", c, filepath.Join(t.TempDir(), "i")); auth != "" && err != ErrNotFound {
				t.Errorf("%s, credential %v: %v", auth, c, err)
			}
		}
		if auth == "" && len(r.Logins) > 0 {
			t.Error("a credential was sent to a registry that did not ask for it")
		}
	}
}

func TestFetchErrors(t *testing.T) {
	t.Parallel()
	r := imagetest.New(t)
	good := r.Blobs.Image(t, "amd64", imagetest.Tar(t, "a", "1"))
	r.Tags["a:1"] = good
	r.Tags["a:list"] = r.Blobs.Index(t, "linux/amd64", string(good))
	r.Tags["a:text"] = []byte("<html>")
	layer := imagetest.Tar(t, "changed", "1")
	r.Tags["a:changed"] = r.Blobs.Image(t, "amd64", layer)
	r.Blobs[imagetest.Digest(layer)] = []byte("something else")
	r.Blobs["sha256:"+strings.Repeat("b", 64)] = good
	try := func(ref, platform string, change func(*Config)) error {
		_, err := fetcher(r, change).Fetch(ctx, ref, platform, nil, filepath.Join(t.TempDir(), "i"))
		return err
	}
	for name, c := range map[string]struct {
		ref, platform string
		change        func(*Config)
		want          error
	}{
		"missing":        {r.Host + "/a:2", "", nil, ErrNotFound},
		"not a manifest": {r.Host + "/a:text", "", nil, ErrInvalid},
		"changed layer":  {r.Host + "/a:changed", "", nil, ErrInvalid},
		"changed digest": {r.Host + "/a@sha256:" + strings.Repeat("b", 64), "", nil, ErrInvalid},
		"platform":       {r.Host + "/a:list", "linux/arm64", nil, ErrPlatform},
		"bad platform":   {r.Host + "/a:1", "arm64", nil, ErrPlatform},
		"too large":      {r.Host + "/a:1", "", func(c *Config) { c.MaxSize = 10 }, ErrTooLarge},
		"not public":     {r.Host + "/a:1", "", func(c *Config) { c.PrivateHosts = nil }, egress.ErrNotPublic},
		"not allowed":    {r.Host + "/a:1", "", func(c *Config) { c.AllowedHosts = []string{"ghcr.io"} }, ErrHost},
		"certificate":    {r.Host + "/a:1", "", func(c *Config) { c.RootCAs = nil }, ErrConnection},
		"disabled":       {r.Host + "/a:1", "", func(c *Config) { c.Enabled = false }, ErrDisabled},
		"reference":      {"A", "", nil, ErrRef},
	} {
		if err := try(c.ref, c.platform, c.change); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for status, want := range map[int]error{403: ErrNotFound, 429: ErrRate, 500: ErrConnection, 401: ErrNotFound} {
		r.Lock()
		r.Fail = status
		r.Unlock()
		if err := try(r.Host+"/a:1", "", nil); !errors.Is(err, want) {
			t.Errorf("%d: %v", status, err)
		}
	}
	r.Lock()
	r.Fail, r.Auth, r.Realm = 0, "bearer", "http://127.0.0.1/token"
	r.Unlock()
	if err := try(r.Host+"/a:1", "", nil); err != ErrNotFound {
		t.Errorf("a token over http: %v", err)
	}
	if slices.Contains(r.Asked, "/token") {
		t.Error("asked for the token over http")
	}
	stop, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := fetcher(r, nil).Fetch(stop, r.Host+"/a:1", "", nil, filepath.Join(t.TempDir(), "i")); err != context.Canceled {
		t.Errorf("canceled: %v", err)
	}
	if _, err := fetcher(r, nil).Fetch(ctx, r.Host+"/a:1", "", nil, t.TempDir()); !errors.Is(err, fs.ErrExist) {
		t.Errorf("existing directory: %v", err)
	}
	if err := explain(ctx, &fs.PathError{Op: "write", Path: "/secret", Err: fs.ErrPermission}); strings.Contains(err.Error(), "/secret") || err == ErrConnection {
		t.Errorf("disk: %v", err)
	}
}
