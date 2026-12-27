package java

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

// index is a Maven index that answers any hash with the same artifacts.
func index(t *testing.T, status int, found ...artifact) (url string, asked *atomic.Int32) {
	t.Helper()
	asked = &atomic.Int32{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if q := r.URL.Query().Get("q"); len(q) != len(`1:""`)+40 {
			t.Errorf("query %q", q)
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"response": map[string]any{"docs": found}})
	}))
	t.Cleanup(ts.Close)
	return ts.URL, asked
}

func TestCentralLookup(t *testing.T) {
	jar := plugintest.Zip(map[string][]byte{"a/B.class": nil, "META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n")})
	url, asked := index(t, 200, artifact{"org.acme", "tool", "2.1"}, artifact{"org.acme", "tool", "2.14.1"})
	catalog := func(name string, content []byte) (*model.Component, error) {
		t.Helper()
		c := newCataloger(t, map[string]any{"central_lookup": true, "central_url": url})
		if plugin.IsOffline(c) {
			t.Error("a plugin that uses the network says it does not")
		}
		part, err := c.Catalog(context.Background(), plugintest.NewInput(name, content, nil))
		return part.Components[0], err
	}
	c, err := catalog("tool-2.14.1.jar", jar)
	if err != nil || c.PURL != "pkg:maven/org.acme/tool@2.14.1" || c.Identified.Method != model.IDFingerprint {
		t.Errorf("%+v, %v", c, err)
	}
	// Known by now, and ambiguous without the version in the name.
	if c, err := catalog("tool.jar", jar); err != nil || c.PURL != "" || asked.Load() != 1 {
		t.Errorf("%+v, %v, asked %d times", c, err, asked.Load())
	}
	// The metadata of the archive is enough.
	if c, err := catalog("x.jar", plugintest.Zip(map[string][]byte{"META-INF/maven/g/a/pom.properties": pomProperties("g", "a", "1")})); err != nil || c.PURL != "pkg:maven/g/a@1" || asked.Load() != 1 {
		t.Errorf("%+v, %v, asked %d times", c, err, asked.Load())
	}
}

func TestCentralFailures(t *testing.T) {
	jar := func(i int) plugin.Input {
		return plugintest.NewInput("log4j-core-2.14.1.jar", plugintest.Zip(map[string][]byte{"a": []byte(fmt.Sprint(i))}), nil)
	}
	url, asked := index(t, 503)
	c := newCataloger(t, map[string]any{"central_lookup": true, "central_url": url})
	var warnings atomic.Int32
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			part, err := c.Catalog(context.Background(), jar(i))
			if err != nil {
				warnings.Add(1)
			}
			if part.Components[0].PURL != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" {
				t.Errorf("without the index: %+v", part.Components[0])
			}
		})
	}
	wg.Wait()
	if warnings.Load() != 1 || asked.Load() > 4 {
		t.Errorf("%d warnings, asked %d times", warnings.Load(), asked.Load())
	}

	for name, handler := range map[string]http.HandlerFunc{
		"not JSON":   func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") },
		"other JSON": func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "{}") },
		"cut":        func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		ts := httptest.NewServer(handler)
		c := newCataloger(t, map[string]any{"central_lookup": true, "central_url": strings.Replace(ts.URL, "http://", "http://u:s3cret@", 1)})
		if _, err := c.Catalog(context.Background(), jar(0)); err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v", name, err)
		}
		ts.Close()
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	x, err := newCentral(url)
	if err != nil {
		t.Fatal(err)
	}
	for range cap(x.slots) {
		x.slots <- struct{}{}
	}
	if _, err := x.lookup(canceled, strings.Repeat("0", 40)); err == nil {
		t.Error("canceled")
	}
	for _, u := range []string{"ftp://x", "nowhere", "http://[x"} {
		if _, err := Factory(map[string]any{"central_lookup": true, "central_url": u}, nil); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestChoose(t *testing.T) {
	a, b := artifact{"g", "tool", "1"}, artifact{"g", "tool-core", "1"}
	for _, c := range []struct {
		found []artifact
		stem  string
		want  *artifact
	}{
		{nil, "x", nil}, {[]artifact{a}, "renamed", &a}, {[]artifact{{Name: "x"}, a}, "renamed", &a}, {[]artifact{a, b}, "renamed", nil},
		{[]artifact{a, b}, "tool-core-1", &b}, {[]artifact{a, b}, "tool-1-custom", &a}, {[]artifact{a, {"other", "tool", "1"}}, "tool-1", nil},
	} {
		if got := choose(c.found, c.stem); (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%v %s: %v, want %v", c.found, c.stem, got, c.want)
		}
	}
}

func TestRelocated(t *testing.T) {
	files := map[string][]byte{
		"META-INF/maven/com.google.guava/guava/pom.properties":              pomProperties("com.google.guava", "guava", "30.1.1-jre"),
		"META-INF/maven/org.acme/fat/pom.properties":                        pomProperties("org.acme", "fat", "1.0"),
		"META-INF/io.netty.versions.properties":                             []byte("netty-common.version=4.1.100.Final\nnetty-common.buildDate=x\nnetty-buffer.version=4.1.100.Final\n"),
		"io/grpc/netty/shaded/io/netty/handler/ssl/SslHandler.class":        nil,
		"META-INF/versions/9/io/grpc/netty/shaded/io/netty/buffer/X.class":  nil,
		"org/acme/thirdparty/com/google/common/collect/Lists.class":         nil, // its metadata is there
		"WEB-INF/classes/org/acme/shaded/org/bouncycastle/crypto/Any.class": nil,
		"org/acme/shaded/org/yaml/snakeyaml/Yaml.class":                     nil,
		"org/acme/shaded/org/yaml/snakeyaml/nodes/Node.class":               nil,
		"com/google/gson/internal/Not.class":                                nil, // not relocated
		"WEB-INF/classes/org/apache/commons/io/NotRelocated.class":          nil,
		"org/acme/com/google/protobufs/OtherPackage.class":                  nil,
		"org/acme/org/jsoup/only-a-resource.txt":                            nil,
	}
	part, err := newCataloger(t, nil).Catalog(context.Background(), plugintest.NewInput("fat-1.0.jar", plugintest.Zip(files), nil))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*model.Component{}
	for _, c := range part.Components {
		if c.Properties["chark:embedded"] == "relocated" {
			got[c.Name] = c
		}
	}
	if len(got) != 4 {
		t.Fatalf("%v", got)
	}
	if c := got["netty-handler"]; c.PURL != "pkg:maven/io.netty/netty-handler@4.1.100.Final" || c.Properties["chark:relocated:prefix"] != "io.grpc.netty.shaded" ||
		c.Locations[0] != "fat-1.0.jar!/io/grpc/netty/shaded/io/netty/handler/ssl" || c.Identified.Method != model.IDPackage {
		t.Errorf("netty: %+v", c)
	}
	if c := got["netty-buffer"]; c.Version != "4.1.100.Final" {
		t.Errorf("in META-INF/versions: %+v", c)
	}
	if c := got["bcprov"]; c.PURL != "" || c.Group != "org.bouncycastle" || c.Properties["chark:relocated:prefix"] != "org.acme.shaded" {
		t.Errorf("several names: %+v", c)
	}
	if c := got["snakeyaml"]; c.PURL != "pkg:maven/org.yaml/snakeyaml" || c.Version != "" {
		t.Errorf("unknown version: %+v", c)
	}
	n := 0
	for _, r := range part.Relationships {
		if r.From == part.Components[0].ID && r.Type == model.RelContains {
			n++
		}
	}
	if n != 5 {
		t.Errorf("%d contained components, want 5", n)
	}

	files["META-INF/io.netty.versions.properties"] = []byte("a.version=1\nb.version=2\n")
	part, _ = newCataloger(t, nil).Catalog(context.Background(), plugintest.NewInput("fat-1.0.jar", plugintest.Zip(files), nil))
	for _, c := range part.Components {
		if c.Name == "netty-buffer" && c.Version != "" {
			t.Errorf("two releases: %+v", c)
		}
	}
}
