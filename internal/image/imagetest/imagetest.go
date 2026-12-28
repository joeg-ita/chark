// Package imagetest builds images of containers and serves them from a registry on this machine.
package imagetest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Token is the password of the private registries.
const Token = "s3cret-registry-token"

const bearer = "short-lived-token"

// Media types of the documents.
const (
	Index    = "application/vnd.oci.image.index.v1+json"
	Manifest = "application/vnd.oci.image.manifest.v1+json"
	layer    = "application/vnd.oci.image.layer.v1.tar+gzip"
)

// Tar returns a tar. The names that end in "/" are directories; the contents that begin with
// "-> " are symbolic links.
func Tar(t testing.TB, namesAndContents ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for i := 0; i < len(namesAndContents); i += 2 {
		name, content := namesAndContents[i], namesAndContents[i+1]
		h := &tar.Header{Name: name, Mode: 0o644, Typeflag: tar.TypeReg, Size: int64(len(content))}
		if strings.HasSuffix(name, "/") {
			h.Typeflag, h.Mode = tar.TypeDir, 0o755
		} else if link, ok := strings.CutPrefix(content, "-> "); ok {
			h.Typeflag, h.Linkname, h.Size, content = tar.TypeSymlink, link, 0, ""
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Gzip compresses.
func Gzip(t testing.TB, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Digest of a content.
func Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Config is the configuration of an image for an architecture.
func Config(arch string) string {
	return `{"os":"linux","architecture":"` + arch + `","created":"2026-12-01T10:00:00Z","config":{"Env":["PASSWORD=hunter2"],"Labels":{"org.opencontainers.image.revision":"abc123"}}}`
}

// Docker returns an archive like that of "docker save".
func Docker(t testing.TB, tag string, layers ...[]byte) []byte {
	t.Helper()
	files := []string{}
	var names []string
	for i, l := range layers {
		n := fmt.Sprintf("%064d/layer.tar", i)
		names, files = append(names, n), append(files, n, string(l))
	}
	m, err := json.Marshal([]map[string]any{{"Config": "config.json", "RepoTags": []string{tag}, "Layers": names}})
	if err != nil {
		t.Fatal(err)
	}
	return Tar(t, append(files, "config.json", Config("amd64"), "manifest.json", string(m))...)
}

type object = map[string]any

func descriptor(typ string, b []byte) object {
	return object{"mediaType": typ, "digest": Digest(b), "size": len(b)}
}

// Blobs are the contents of images by digest.
type Blobs map[string][]byte

func (b Blobs) add(typ string, content []byte) object {
	d := descriptor(typ, content)
	b[Digest(content)] = content
	return d
}

// Image adds an image and returns its manifest.
func (b Blobs) Image(t testing.TB, arch string, layers ...[]byte) []byte {
	t.Helper()
	ds := []object{}
	for _, l := range layers {
		ds = append(ds, b.add(layer, l))
	}
	m, err := json.Marshal(object{"schemaVersion": 2, "mediaType": Manifest, "config": b.add("application/vnd.oci.image.config.v1+json", []byte(Config(arch))), "layers": ds})
	if err != nil {
		t.Fatal(err)
	}
	b[Digest(m)] = m
	return m
}

// Index adds an index of images; platforms are like "linux/arm64/v8", "" for none.
func (b Blobs) Index(t testing.TB, platformsAndManifests ...string) []byte {
	t.Helper()
	ds := []object{}
	for i := 0; i < len(platformsAndManifests); i += 2 {
		d := descriptor(Manifest, []byte(platformsAndManifests[i+1]))
		if p := strings.Split(platformsAndManifests[i]+"//", "/"); p[0] != "" {
			d["platform"] = object{"os": p[0], "architecture": p[1], "variant": p[2]}
		}
		ds = append(ds, d)
	}
	m, err := json.Marshal(object{"schemaVersion": 2, "mediaType": Index, "manifests": ds})
	if err != nil {
		t.Fatal(err)
	}
	b[Digest(m)] = m
	return m
}

// Layout returns an archive with the OCI layout.
func (b Blobs) Layout(t testing.TB, index []byte) []byte {
	t.Helper()
	files := []string{"oci-layout", `{"imageLayoutVersion":"1.0.0"}`, "index.json", string(index)}
	for d, c := range b {
		files = append(files, "blobs/"+strings.Replace(d, ":", "/", 1), string(c))
	}
	return Tar(t, files...)
}

// Registry is a registry and its server. The fields can be changed under Lock.
type Registry struct {
	sync.Mutex
	Host   string // 127.0.0.1:port
	Pool   *x509.CertPool
	Blobs  Blobs
	Tags   map[string][]byte // the manifests by "repository:tag"
	Auth   string            // "", "bearer" or "basic"
	Fail   int               // the status of every answer, if not 0
	Realm  string            // of the token, if not that of this server
	Asked  []string          // the paths requested
	Logins []string          // the passwords received
}

// New starts an empty registry.
func New(t testing.TB) *Registry {
	t.Helper()
	r := &Registry{Blobs: Blobs{}, Tags: map[string][]byte{}, Pool: x509.NewCertPool()}
	srv := httptest.NewTLSServer(r)
	t.Cleanup(srv.Close)
	r.Host = strings.TrimPrefix(srv.URL, "https://")
	r.Pool.AddCert(srv.Certificate())
	return r
}

// ServeHTTP implements http.Handler.
func (r *Registry) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.Lock()
	defer r.Unlock()
	r.Asked = append(r.Asked, q.URL.Path)
	_, password, basic := q.BasicAuth()
	if basic {
		r.Logins = append(r.Logins, password)
	}
	if q.URL.Path == "/token" {
		if password != Token || !strings.HasSuffix(q.URL.Query().Get("scope"), ":pull") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, `{"access_token":%q}`, bearer)
		return
	}
	switch {
	case r.Fail != 0:
		w.WriteHeader(r.Fail)
		return
	case r.Auth == "bearer" && q.Header.Get("Authorization") != "Bearer "+bearer:
		realm := r.Realm
		if realm == "" {
			realm = "https://" + r.Host + "/token"
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+realm+`",service="test"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	case r.Auth == "basic" && password != Token:
		w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p := strings.TrimPrefix(q.URL.Path, "/v2/")
	var b []byte
	var ok bool
	if repo, id, found := strings.Cut(p, "/manifests/"); found {
		if b, ok = r.Tags[repo+":"+id]; !ok {
			b, ok = r.Blobs[id]
		}
	} else if _, id, found := strings.Cut(p, "/blobs/"); found {
		b, ok = r.Blobs[id]
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = w.Write(b)
}
