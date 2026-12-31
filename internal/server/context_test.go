package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

const contextDocument = `{"statements":[{"asset":"MD5","paths":["cache/**"],"purpose":"checksum","reason":"names of files","expires":"9999-12-31"}]}`

func TestCryptoContext(t *testing.T) {
	f := setup(t)
	p := f.project("web")
	f.user("root", authz.SystemAdmin)
	root := f.login("root")
	const docs = "/api/v1/projects/web/context"
	if d := call[api.CryptoContextInfo](f, root, "PUT", docs+"/main", contextDocument, 200); d.Name != "main" || d.Statements != 1 || d.Expired != 0 || d.CreatedBy != "root" {
		t.Errorf("%+v", d)
	}
	if d := call[api.CryptoContextInfo](f, root, "PUT", docs+"/main", strings.Replace(contextDocument, "9999", "2020", 1), 200); d.Expired != 1 {
		t.Errorf("%+v", d)
	}
	if d := call[api.CryptoContext](f, root, "GET", docs+"/main", "", 200); len(d.Statements) != 1 || d.Statements[0].Paths[0] != "cache/**" {
		t.Errorf("%+v", d)
	}
	f.refused(root, "GET", docs+"/other", "", 404, "not_found")
	for name, body := range map[string]string{"empty": `{}`, "no reason": strings.Replace(contextDocument, "names of files", "", 1), "unknown key": strings.Replace(contextDocument, "reason", "why", 1),
		"target": strings.Replace(contextDocument, `"asset"`, `"target":"nobody","asset"`, 1)} {
		t.Log(name)
		f.refused(root, "PUT", docs+"/main", body, 400, "invalid_request")
	}
	f.refused(root, "PUT", docs+"/Not%20a%20slug", contextDocument, 400, "invalid_request")
	for i := range maxContexts - 1 {
		if err := f.store.SetCryptoContext(ctx, store.CryptoContext{ProjectID: p.ID, Name: fmt.Sprint("d", i), Data: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
	}
	f.refused(root, "PUT", docs+"/more", contextDocument, 400, "invalid_request")
	call[api.CryptoContextInfo](f, root, "PUT", docs+"/main", contextDocument, 200) // one that is there
	if l := call[api.CryptoContextList](f, root, "GET", docs, "", 200); len(l.Items) != maxContexts {
		t.Errorf("%d documents", len(l.Items))
	}
	if w := send(f.srv, root, "DELETE", docs+"/main", ""); w.Code != 204 {
		t.Errorf("delete: %d", w.Code)
	}
}
