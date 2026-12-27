package server

import (
	"os"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/pkg/api"
)

// Every route must be in the reference of the documentation, in both languages, and nothing else.
func TestDocsRoutes(t *testing.T) {
	for _, f := range []string{"api.md", "api.it.md"} {
		b, err := os.ReadFile("../../docs/content/guida/" + f)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range (&Server{}).table() {
			path, ok := strings.CutPrefix(r.path, api.Prefix)
			if !ok {
				if !strings.Contains(string(b), "`"+r.method+" "+path+"`") {
					t.Errorf("%s does not have %s %s", f, r.method, path)
				}
				continue
			}
			n++
			if rest, ok := strings.CutPrefix(path, "/projects/{project}/"); ok {
				path = "…/" + rest // as the page says
			}
			if !strings.Contains(string(b), "| `"+r.method+"` | `"+path+"` |") {
				t.Errorf("%s does not have %s %s", f, r.method, path)
			}
		}
		rows := 0
		for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
			rows += strings.Count(string(b), "| `"+m+"` | `")
		}
		if rows != n {
			t.Errorf("%s has %d routes, the server %d", f, rows, n)
		}
	}
}
