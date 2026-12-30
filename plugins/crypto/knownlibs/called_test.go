package knownlibs

import (
	"context"
	"testing"

	"github.com/joeg-ita/chark/pkg/model"
)

func TestCalled(t *testing.T) {
	comp := func(id, ecosystem, group, name, version string, at ...string) *model.Component {
		return &model.Component{ID: id, Ecosystem: ecosystem, Group: group, Name: name, Version: version, Locations: at}
	}
	bc := func(id, version, at string) *model.Component {
		return comp(id, "maven", "org.bouncycastle", "bcprov-jdk18on", version, at)
	}
	const rsa = "org.bouncycastle.crypto.signers.RSADigestSigner"
	for name, c := range map[string]struct {
		location, api string
		components    []*model.Component
		want          string
	}{
		"lock file above":   {"svc/src/a.py", "jwt.encode", []*model.Component{comp("a", "pypi", "", "pyjwt", "2", "svc/poetry.lock")}, "a"},
		"lock file beside":  {"svc/a.py", "jwt.encode", []*model.Component{comp("a", "pypi", "", "pyjwt", "2", "other/poetry.lock")}, ""},
		"similar directory": {"service/a.py", "jwt.encode", []*model.Component{comp("a", "pypi", "", "pyjwt", "2", "serv/poetry.lock")}, ""},
		"the nearest": {"svc/a.py", "jwt.encode", []*model.Component{comp("a", "pypi", "", "pyjwt", "1", "poetry.lock"),
			comp("b", "pypi", "", "pyjwt", "2", "svc/poetry.lock")}, "b"},
		"more versions": {"a.py", "jwt.encode", []*model.Component{comp("a", "pypi", "", "pyjwt", "1", "x.lock"), comp("b", "pypi", "", "pyjwt", "2", "y.lock")}, ""},
		"copies": {"a.py", "jwt.encode", []*model.Component{comp("b", "pypi", "", "pyjwt", "2", "x.lock"), comp("a", "pypi", "", "pyjwt", "2", "y.lock"),
			comp("0", "pypi", "", "pyjwt", "", "pyproject.toml")}, "a"},
		"another ecosystem":    {"a.js", "jwt.encode", []*model.Component{comp("a", "pypi", "", "pyjwt", "2", "poetry.lock")}, ""},
		"another package":      {"a.py", "jwt.encode", []*model.Component{comp("a", "pypi", "", "rsa", "2", "poetry.lock")}, ""},
		"platform":             {"a.py", "hashlib.md5", []*model.Component{comp("a", "pypi", "", "pyjwt", "2", "poetry.lock")}, ""},
		"no language":          {"nginx.conf", "jwt.encode", []*model.Component{comp("a", "pypi", "", "pyjwt", "2", "poetry.lock")}, ""},
		"installed":            {"src/a.js", "node-forge.md", []*model.Component{comp("a", "npm", "", "node-forge", "1", "node_modules/node-forge/package.json")}, "a"},
		"installed elsewhere":  {"src/a.js", "node-forge.md", []*model.Component{comp("a", "npm", "", "node-forge", "1", "web/node_modules/node-forge/package.json")}, ""},
		"source in an archive": {"src.tgz!/app/a.py", "jwt.encode", []*model.Component{comp("a", "pypi", "", "pyjwt", "2", "src.tgz!/app/poetry.lock")}, "a"},
		"war": {"a.ear!/w.war!/WEB-INF/classes/A.class", rsa, []*model.Component{bc("a", "1.70", "a.ear!/w.war!/WEB-INF/lib/bcprov.jar"),
			bc("b", "1.80", "a.ear!/other.war!/WEB-INF/lib/bcprov.jar")}, "a"},
		"ear":                  {"a.ear!/w.war!/WEB-INF/classes/A.class", rsa, []*model.Component{bc("a", "1.70", "a.ear!/lib/bcprov.jar")}, "a"},
		"jar beside":           {"a.ear!/w.war!/WEB-INF/lib/x.jar!/A.class", rsa, []*model.Component{bc("a", "1.70", "a.ear!/w.war!/WEB-INF/lib/bcprov.jar")}, "a"},
		"made of many":         {"app.jar!/A.class", rsa, []*model.Component{bc("a", "1.70", "app.jar")}, "a"},
		"pom of the module":    {"m/src/main/java/A.java", rsa, []*model.Component{bc("a", "1.70", "m/pom.xml")}, "a"},
		"module of Go":         {"a.go", "github.com/golang-jwt/jwt/v5.SigningMethodRS256", []*model.Component{comp("a", "golang", "", "github.com/golang-jwt/jwt/v5", "v5.2.0", "go.mod")}, "a"},
		"the longest module":   {"a.go", "example.org/a/b/c.F", []*model.Component{comp("a", "golang", "", "example.org/a", "1", "go.mod"), comp("b", "golang", "", "example.org/a/b", "1", "go.mod")}, "b"},
		"no module":            {"a.go", "example.org/x.F", []*model.Component{comp("a", "golang", "", "example.org/a", "1", "go.mod")}, ""},
		"standard library":     {"a.go", "crypto/rsa.GenerateKey", []*model.Component{comp("a", "golang", "", "stdlib", "1.24", "go.mod")}, "a"},
		"nothing that is said": {"a.py", "", []*model.Component{comp("a", "pypi", "", "pyjwt", "2", "poetry.lock")}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			for range 2 { // the order of the components does not matter
				s := model.New()
				s.Components = c.components
				s.CryptoAssets = []*model.CryptoAsset{{ID: "k", Evidence: []model.Evidence{{Location: c.location, API: c.api}}}}
				if err := (analyzer{}).Analyze(context.Background(), s); err != nil {
					t.Fatal(err)
				}
				if got := s.Asset("k").Evidence[0].Library; got != c.want {
					t.Errorf("library %q, want %q", got, c.want)
				}
				for i, j := 0, len(c.components)-1; i < j; i, j = i+1, j-1 {
					c.components[i], c.components[j] = c.components[j], c.components[i]
				}
			}
		})
	}
}
