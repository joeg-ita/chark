package python

import (
	"context"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/plugin"
	"github.com/joeg-ita/chark/pkg/plugin/plugintest"
)

// asks returns the purls and the scopes of what a manifest asks for.
func asks(t *testing.T, name, content string, siblings ...string) (string, error) {
	t.Helper()
	p, err := Factory(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for i := 0; i < len(siblings); i += 2 {
		files[siblings[i]] = []byte(siblings[i+1])
	}
	in := plugintest.NewInput(name, []byte(content), files)
	if !p.(plugin.Cataloger).Match(in.File()) {
		t.Fatalf("%s does not match", name)
	}
	part, err := p.(plugin.Cataloger).Catalog(context.Background(), in)
	var out []string
	if part != nil {
		for _, c := range part.Components {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(c.PURL, "pkg:")+" "+c.Scope))
		}
	}
	return strings.Join(out, ", "), err
}

func TestManifests(t *testing.T) {
	for _, c := range []struct{ name, doc, want string }{
		{"pyproject.toml", `[project]
dependencies = ["Django==4.2.1", "requests[socks]>=2; python_version > '3'", "x @ https://example.com/x.whl"]
[project.optional-dependencies]
pg = ["psycopg (>=3)"]
[dependency-groups]
dev = ["pytest", {include-group = "x"}]`, "pypi/django@4.2.1, pypi/requests, pypi/x, pypi/psycopg optional, pypi/pytest excluded"},
		{"pyproject.toml", `[tool.poetry.dependencies]
python = "^3.9"
flask = "==3.0.0"
rich = {version = "^13", optional = true}
mine = {path = "x"}
[tool.poetry.dev-dependencies]
black = "*"
[tool.poetry.group.main.dependencies]
a = "1"
[tool.poetry.group.docs.dependencies]
sphinx = "1"`, "pypi/flask@3.0.0, pypi/rich optional, pypi/black excluded, pypi/sphinx excluded, pypi/a"},
		{"Pipfile", "[packages]\nflask = \"==3.0.0\"\n[dev-packages]\npytest = \"*\"", "pypi/flask@3.0.0, pypi/pytest excluded"},
		{"setup.cfg", "[metadata]\ninstall_requires = no\n[options]\ninstall_requires =\n    a==1.0\n    # b\n    c>=2\npackages = x\n    d\n", "pypi/a@1.0, pypi/c"},
		{"setup.py", "setup(name='x', install_requires=[\n  'a[x]==1.0',  # it's old\n  \"c>=2\",\n], extras_require={'d': ['e']})", "pypi/a@1.0, pypi/c"},
		{"docs-requirements.txt", "mkdocs==1.5.0", "pypi/mkdocs@1.5.0"},
		{"requirements/prod.txt", "a==1.0", "pypi/a@1.0"},
	} {
		got, err := asks(t, c.name, c.doc)
		if got != c.want || (err == nil) != strings.HasSuffix(c.name, ".txt") {
			t.Errorf("%s: %s, %v; want %s", c.name, got, err, c.want)
		}
	}
	for _, siblings := range [][]string{{"x/uv.lock", ""}, {"x/requirements.txt", ""}, {"uv.lock", "", "pyproject.toml", "[tool.uv.workspace]"}} {
		if got, err := asks(t, "x/pyproject.toml", "[project]\ndependencies = ['a']", siblings...); got != "" || err != nil {
			t.Errorf("with %v: %s, %v", siblings, got, err)
		}
	}
	for name, doc := range map[string]string{"pyproject.toml": "[", "Pipfile": "[", "setup.py": "setup(install_requires=read())"} {
		if _, err := asks(t, name, doc); err == nil || !strings.Contains(err.Error(), "parsing "+name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, err := asks(t, "setup.py", "setup()"); got != "" || err != nil {
		t.Errorf("%s, %v", got, err)
	}
}
