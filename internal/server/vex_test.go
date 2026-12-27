package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

func TestVEX(t *testing.T) {
	f := setup(t)
	p := f.project("web")
	f.user("root", authz.SystemAdmin)
	root := f.login("root")
	const docs = "/api/v1/projects/web/vex"
	if d := call[api.VEXDocument](f, root, "PUT", docs+"/triage", vexDocument, 200); d.Name != "triage" || d.Statements != 1 || d.CreatedBy != "root" {
		t.Errorf("%+v", d)
	}
	if d := call[map[string]any](f, root, "GET", docs+"/triage", "", 200); d["author"] != "Ada" {
		t.Errorf("%+v", d)
	}
	f.refused(root, "PUT", docs+"/triage", `{}`, 400, "invalid_request")
	f.refused(root, "PUT", docs+"/Not%20a%20slug", vexDocument, 400, "invalid_request")
	f.refused(root, "GET", docs+"/other", "", 404, "not_found")
	for i := range maxVEX - 1 {
		if err := f.store.SetVEX(ctx, store.VEXDocument{ProjectID: p.ID, Name: fmt.Sprint("d", i), Data: []byte("{}")}); err != nil {
			t.Fatal(err)
		}
	}
	f.refused(root, "PUT", docs+"/more", vexDocument, 400, "invalid_request")
	call[api.VEXDocument](f, root, "PUT", docs+"/triage", strings.Replace(vexDocument, "Ada", "Bob", 1), 200) // one that is there
	if l := call[api.VEXDocumentList](f, root, "GET", docs, "", 200); len(l.Items) != maxVEX {
		t.Errorf("%d documents", len(l.Items))
	}
	if w := send(f.srv, root, "DELETE", docs+"/triage", ""); w.Code != 204 {
		t.Errorf("delete: %d", w.Code)
	}
}
