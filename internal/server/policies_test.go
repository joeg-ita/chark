package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

func TestPolicies(t *testing.T) {
	f := setup(t)
	p := f.project("web")
	f.user("root", authz.SystemAdmin)
	root := f.login("root")
	x, err := f.store.CreateTarget(ctx, store.Target{ProjectID: p.ID, Slug: "x", Name: "X", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	sc, err := f.store.CreateScan(ctx, store.Scan{ProjectID: p.ID, CreatedByKind: authz.KindUser, CreatedByID: "a", CreatedByName: "a", CreatedAt: time.Now(),
		TargetID: x.ID, Name: "x", Kind: store.KindGit, GitURL: "https://github.com/a/x"}, store.Quota{Queue: 10})
	if err != nil {
		t.Fatal(err)
	}
	const policies = "/api/v1/projects/web/policies"
	check := "/api/v1/projects/web/scans/" + sc.ID + "/policy"
	body := func(rego string) string {
		b, _ := json.Marshal(api.SetPolicyRequest{Rego: rego})
		return string(b)
	}
	const log4j = "package chark\n%s contains c.name if { some c in input.components; startswith(c.name, \"log4j\") }"
	f.refused(root, "GET", check, "", 409, "scan_active")
	finish(t, f.store, true)
	if r := call[api.PolicyResult](f, root, "GET", check, "", 200); r.Passed || len(r.Policies) != 0 {
		t.Errorf("passed without policies: %+v", r)
	}
	if got := call[api.Policy](f, root, "PUT", policies+"/release", body(fmt.Sprintf(log4j, "warn")), 200); got.CreatedBy != "root" {
		t.Errorf("%+v", got)
	}
	if r := call[api.PolicyResult](f, root, "GET", check, "", 200); !r.Passed || len(r.Violations) != 1 || r.Violations[0].Level != "warn" {
		t.Errorf("a warning: %+v", r)
	}
	if r := call[api.PolicyResult](f, root, "POST", check, body(fmt.Sprintf(log4j, "deny")), 200); r.Passed || len(r.Violations) != 1 || r.Violations[0].Message != "log4j-core" || r.Policies[0] != "test" {
		t.Errorf("a denial: %+v", r)
	}
	f.refused(root, "POST", check, body("package chark"), 400, "invalid_request")
	f.refused(root, "POST", check, body("package chark\ndeny if true"), 400, "invalid_request")
	f.refused(root, "POST", check, `{"x":1}`, 400, "invalid_request")
	f.refused(root, "PUT", policies+"/release", body("package chark"), 400, "invalid_request")
	f.refused(root, "PUT", policies+"/release", body(strings.Repeat("#", maxRego+1)), 400, "invalid_request")
	f.refused(root, "PUT", policies+"/release", `[]`, 400, "invalid_request")
	f.refused(root, "PUT", policies+"/A%20b", body("x"), 400, "invalid_request")
	for i := range maxPolicies - 1 {
		if err := f.store.SetPolicy(ctx, store.Policy{ProjectID: p.ID, Name: fmt.Sprint("p", i), Rego: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	f.refused(root, "PUT", policies+"/more", body(fmt.Sprintf(log4j, "deny")), 400, "invalid_request")
	if l := call[api.PolicyList](f, root, "GET", policies, "", 200); len(l.Items) != maxPolicies {
		t.Errorf("%d policies", len(l.Items))
	}
	if w := send(f.srv, root, "DELETE", policies+"/release", ""); w.Code != 204 {
		t.Errorf("delete: %d", w.Code)
	}
}
