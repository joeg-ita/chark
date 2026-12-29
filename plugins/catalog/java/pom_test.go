package java

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

func pomPURLs(t *testing.T, c plugin.Cataloger, name, content string, siblings map[string][]byte) (string, *model.Partial, error) {
	t.Helper()
	part, err := c.Catalog(context.Background(), plugintest.NewInput(name, []byte(content), siblings))
	var out []string
	if part != nil {
		for _, x := range part.Components {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(x.PURL, "pkg:maven/")+" "+x.Scope))
		}
	}
	return strings.Join(out, ", "), part, err
}

const (
	rootPOM = `<project><groupId>g</groupId><artifactId>root</artifactId><version>1.0</version>
<properties><a.version>2.0</a.version><over>root</over></properties>
<modules><module>child</module><module>bom</module></modules>
<dependencyManagement><dependencies>
<dependency><groupId>x</groupId><artifactId>a</artifactId><version>${a.version}</version></dependency>
<dependency><groupId>x</groupId><artifactId>t</artifactId><version>3.0</version><scope>test</scope></dependency>
<dependency><groupId>x</groupId><artifactId>o</artifactId><version>${over}</version></dependency>
<dependency><groupId>g</groupId><artifactId>bom</artifactId><version>1.0</version><type>pom</type><scope>import</scope></dependency>
</dependencies></dependencyManagement>
<dependencies><dependency><groupId>x</groupId><artifactId>everywhere</artifactId><version>1</version></dependency></dependencies></project>`
	bomPOM = `<project><parent><groupId>g</groupId><artifactId>root</artifactId><version>1.0</version></parent><artifactId>bom</artifactId>
<dependencyManagement><dependencies>
<dependency><groupId>x</groupId><artifactId>a</artifactId><version>9</version></dependency>
<dependency><groupId>x</groupId><artifactId>b</artifactId><version>4.0</version></dependency>
</dependencies></dependencyManagement></project>`
	childPOM = `<project><parent><groupId>g</groupId><artifactId>root</artifactId><version>1.0</version></parent><artifactId>child</artifactId>
<properties><over>5.0</over></properties><dependencies>
<dependency><groupId>x</groupId><artifactId>a</artifactId></dependency>
<dependency><groupId>x</groupId><artifactId>b</artifactId></dependency>
<dependency><groupId>x</groupId><artifactId>t</artifactId></dependency>
<dependency><groupId>x</groupId><artifactId>o</artifactId></dependency>
<dependency><groupId>x</groupId><artifactId>unknown</artifactId></dependency>
<dependency><groupId>${project.groupId}</groupId><artifactId>sister</artifactId><version>${project.version}</version></dependency>
</dependencies></project>`
)

func TestPOMInheritance(t *testing.T) {
	c := newCataloger(t, nil)
	tree := map[string][]byte{"pom.xml": []byte(rootPOM), "bom/pom.xml": []byte(bomPOM)}
	got, part, err := pomPURLs(t, c, "child/pom.xml", childPOM, tree)
	if want := "g/child@1.0, x/a@2.0 required, x/b@4.0 required, x/t@3.0 excluded, x/o@5.0 required, x/unknown required, g/sister@1.0 required"; got != want || err != nil {
		t.Errorf("%s, %v\nwant %s", got, err, want)
	}
	if p := part.Components[5].Properties["chark:unresolved"]; p != "inherited" {
		t.Errorf("unknown: %q", p)
	}
	// Another file is there, or none: the parent is not in the repository.
	for _, tree := range []map[string][]byte{nil, {"pom.xml": []byte(strings.Replace(rootPOM, "<artifactId>root<", "<artifactId>other<", 1))}, {"pom.xml": []byte("<")}} {
		if got, _, err := pomPURLs(t, newCataloger(t, nil), "child/pom.xml", childPOM, tree); !strings.Contains(got, "x/a required") || err != nil {
			t.Errorf("without parent: %s, %v", got, err)
		}
	}
	moved := strings.Replace(childPOM, "<version>1.0</version></parent>", "<version>1.0</version><relativePath>../../base</relativePath></parent>", 1)
	if got, _, _ := pomPURLs(t, newCataloger(t, nil), "m/child/pom.xml", moved, map[string][]byte{"base/pom.xml": []byte(rootPOM)}); !strings.Contains(got, "x/a@2.0") {
		t.Errorf("relativePath: %s", got)
	}
	none := strings.Replace(childPOM, "<version>1.0</version></parent>", "<version>1.0</version><relativePath/></parent>", 1)
	if got, _, _ := pomPURLs(t, newCataloger(t, nil), "child/pom.xml", none, tree); strings.Contains(got, "x/a@2.0") {
		t.Errorf("an empty relativePath: %s", got)
	}
	// A parent that is its own parent, and lists that import each other.
	loop := `<project><parent><groupId>g</groupId><artifactId>p</artifactId><version>1</version><relativePath>pom.xml</relativePath></parent><artifactId>p</artifactId><modules><module>pom.xml</module></modules>
<dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>p</artifactId><version>1</version><scope>import</scope></dependency></dependencies></dependencyManagement></project>`
	if got, _, err := pomPURLs(t, newCataloger(t, nil), "pom.xml", loop, nil); got != "g/p@1" || err != nil {
		t.Errorf("loop: %s, %v", got, err)
	}
}

func TestPOMPlaceholders(t *testing.T) {
	got, _, err := pomPURLs(t, newCataloger(t, nil), "pom.xml", `<project><groupId>g</groupId><artifactId>a</artifactId><version>${revision}</version><dependencies>
<dependency><groupId>${unknown}</groupId><artifactId>x</artifactId></dependency></dependencies></project>`, nil)
	if got != "g/a" || err == nil || !strings.Contains(err.Error(), "only known by the build") {
		t.Errorf("%s, %v", got, err)
	}
	if got, _, err := pomPURLs(t, newCataloger(t, nil), "pom.xml", `<project><groupId>${groupId}</groupId><artifactId>${artifactId}</artifactId></project>`, nil); got != "" || err != nil {
		t.Errorf("a template: %s, %v", got, err)
	}
	if got, _, err := pomPURLs(t, newCataloger(t, nil), "pom.xml", rootPOM, map[string][]byte{"META-INF/MANIFEST.MF": nil}); got != "" || err != nil {
		t.Errorf("at the root of a jar: %s, %v", got, err)
	}
	if newCataloger(t, nil).Match(plugintest.NewInput("x/pom.xml", nil, nil).WithLocation("a.war!/x/pom.xml").File()) {
		t.Error("the pom.xml in an archive describes its build")
	}
	if !newCataloger(t, nil).Match(plugintest.NewInput("x/pom.xml", nil, nil).WithLocation("src.zip!/x/pom.xml").File()) {
		t.Error("the sources in a zip are a project")
	}
	jar := plugintest.Zip(map[string][]byte{"META-INF/maven/a/b/pom.properties": pomProperties("${groupId}", "${artifactId}", "1"), "META-INF/maven/g/a/pom.properties": pomProperties("g", "a", "${version}")})
	part, err := newCataloger(t, nil).Catalog(context.Background(), plugintest.NewInput("a-1.jar", jar, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range part.Components {
		if strings.Contains(x.PURL+x.Name+x.Version, "$") {
			t.Errorf("%+v", x)
		}
	}
}

func TestPublishedNames(t *testing.T) {
	jar := func(manifest string) []byte {
		return plugintest.Zip(map[string][]byte{"a/B.class": nil, "META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\n" + manifest)})
	}
	for name, c := range map[string]struct{ manifest, purl string }{
		"catalina-ant.jar":                                 {"Implementation-Title: Apache Tomcat\nImplementation-Version: 11.0.30\n", "pkg:maven/org.apache.tomcat/tomcat-catalina-ant@11.0.30"},
		"ecj-4.41.jar":                                     {"Bundle-SymbolicName: org.eclipse.jdt.core.compiler.batch\nBundle-Version: 3.46.100.v20260826-1225\n", "pkg:maven/org.eclipse.jdt/ecj@3.46.100"},
		"ecj-3.47.0.jar":                                   {"Bundle-SymbolicName: org.eclipse.jdt.core.compiler.batch\nBundle-Version: 3.47.0.v20261112-1300\n", "pkg:maven/org.eclipse.jdt/ecj@3.47.0"},
		"jetty-jakarta-servlet-api-5.0.2.jar":              {"Implementation-Version: 5.0.2\n", "pkg:maven/org.eclipse.jetty.toolchain/jetty-jakarta-servlet-api@5.0.2"},
		"jetty-server-12.1.16.jar":                         {"Implementation-Version: 12.1.16\n", "pkg:maven/org.eclipse.jetty/jetty-server@12.1.16"},
		"wiremock-standalone-3.13.3.jar":                   {"", "pkg:maven/org.wiremock/wiremock-standalone@3.13.3"},
		"wrapper.jar":                                      {"Implementation-Title: org.tanukisoftware.wrapper\nImplementation-Version: 3.2.3\n", "pkg:maven/tanukisoft/wrapper@3.2.3"},
		"org.mortbay.jasper.mortbay-apache-el-11.0.29.jar": {"Bundle-SymbolicName: org.mortbay.jasper.mortbay-apache-el\nBundle-Version: 11.0.29\n", "pkg:maven/org.mortbay.jasper/mortbay-apache-el@11.0.29"},
		"gradle/wrapper/gradle-wrapper.jar":                {"Implementation-Title: Gradle\nImplementation-Version: 8.1\n", ""},
	} {
		part, err := newCataloger(t, nil).Catalog(context.Background(), plugintest.NewInput(name, jar(c.manifest), nil))
		if err != nil || part.Components[0].PURL != c.purl {
			t.Errorf("%s: %+v, %v", name, part.Components[0], err)
		}
		if strings.Contains(name, "gradle") && (part.Components[0].Scope != model.ScopeExcluded || part.Components[0].Ecosystem != "") {
			t.Errorf("%s: %+v", name, part.Components[0])
		}
	}
}

func TestTransitive(t *testing.T) {
	dep := func(g, a, v, more string) string {
		return "<dependency><groupId>" + g + "</groupId><artifactId>" + a + "</artifactId><version>" + v + "</version>" + more + "</dependency>"
	}
	pom := func(g, a, v, more string, deps ...string) string {
		return "<project><groupId>" + g + "</groupId><artifactId>" + a + "</artifactId><version>" + v + "</version>" + more + "<dependencies>" + strings.Join(deps, "") + "</dependencies></project>"
	}
	files := map[string]string{
		"/x/a/1/a-1.pom": pom("x", "a", "1", "", dep("x", "b", "1", ""), dep("x", "not", "1", ""), dep("x", "opt", "1", "<optional>true</optional>"), dep("x", "tst", "1", "<scope>test</scope>"), dep("x", "managed", "1", "")),
		"/x/b/1/b-1.pom": "<project><parent><groupId>x</groupId><artifactId>p</artifactId><version>7</version></parent><artifactId>b</artifactId><dependencies><dependency><groupId>x</groupId><artifactId>c</artifactId></dependency>" + dep("x", "not", "1", "") + dep("x", "a", "1", "") + "</dependencies></project>",
		"/x/p/7/p-7.pom": "<project><groupId>x</groupId><artifactId>p</artifactId><version>7</version><dependencyManagement><dependencies>" + dep("x", "c", "3", "") + "</dependencies></dependencyManagement></project>",
		"/x/c/3/c-3.pom": "<",
		"/x/d/1/d-1.pom": pom("x", "d", "1", "", dep("x", "b", "2", ""), dep("x", "only-test", "1", "")),
	}
	status := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != 0 {
			w.WriteHeader(status)
		} else if f, ok := files[strings.TrimPrefix(r.URL.Path, "/repo")]; ok {
			_, _ = w.Write([]byte(f))
		} else {
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	project := pom("g", "app", "1", "<dependencyManagement><dependencies>"+dep("x", "managed", "8", "")+"</dependencies></dependencyManagement>",
		dep("x", "d", "1", "<scope>test</scope>"), dep("x", "a", "1", "<exclusions><exclusion><groupId>x</groupId><artifactId>not</artifactId></exclusion></exclusions>"), dep("x", "..", "1", ""))
	c := newCataloger(t, map[string]any{"resolve_transitive": true, "repository_url": ts.URL + "/repo/"})
	if plugin.IsOffline(c) {
		t.Error("a plugin that uses the network says it does not")
	}
	got, part, err := pomPURLs(t, c, "pom.xml", project, nil)
	if want := "g/app@1, x/d@1 excluded, x/a@1 required, x/..@1 required, x/b@1 required, x/managed@8 required, x/c@3 required, x/only-test@1 excluded"; got != want || err != nil {
		t.Errorf("%s, %v\nwant %s", got, err, want)
	}
	if len(part.Relationships) < 8 {
		t.Errorf("relationships: %d", len(part.Relationships))
	}
	status = 503
	c = newCataloger(t, map[string]any{"resolve_transitive": true, "repository_url": ts.URL + "/down"})
	if got, _, err := pomPURLs(t, c, "pom.xml", project, nil); !strings.HasPrefix(got, "g/app@1, x/d@1 excluded, x/a@1 required") || err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Errorf("without the repository: %s, %v", got, err)
	}
	if _, _, err := pomPURLs(t, c, "pom.xml", project, nil); err != nil {
		t.Errorf("one warning is enough: %v", err)
	}
	if _, err := Factory(map[string]any{"resolve_transitive": true, "repository_url": "ftp://x"}, nil); err == nil {
		t.Error("an address that is not http was accepted")
	}
}
