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

func TestGlobalPoliciesAndExceptions(t *testing.T) {
	f := setup(t)
	p, other := f.project("web"), f.project("other")
	f.user("root", authz.SystemAdmin)
	f.user("secure", authz.SecurityAdmin)
	if err := f.store.SetMember(ctx, p.ID, f.user("boss", "").ID, authz.ProjectAdmin); err != nil {
		t.Fatal(err)
	}
	secure, boss := f.login("secure"), f.login("boss")
	add := func(p store.Project, slug string) string {
		t.Helper()
		x, err := f.store.CreateTarget(ctx, store.Target{ProjectID: p.ID, Slug: slug, Name: slug, CreatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		sc, err := f.store.CreateScan(ctx, store.Scan{ProjectID: p.ID, CreatedByKind: authz.KindUser, CreatedByID: "a", CreatedByName: "a", CreatedAt: time.Now(),
			TargetID: x.ID, Name: "x", Kind: store.KindGit, GitURL: "https://github.com/a/x"}, store.Quota{Queue: 10})
		if err != nil {
			t.Fatal(err)
		}
		finish(t, f.store, true)
		return "/api/v1/projects/" + p.Slug + "/scans/" + sc.ID + "/policy"
	}
	x, y, z := add(p, "x"), add(p, "y"), add(other, "z")
	rego := func(msg string) string {
		b, _ := json.Marshal(api.SetPolicyRequest{Rego: "package chark\ndeny contains \"" + msg + "\" if true"})
		return string(b)
	}
	const exceptions = "/api/v1/projects/web/exceptions"
	accept := func(more string, days int) string {
		return fmt.Sprintf(`{"policy":"rule","message":"no",%s"reason":" later ","expiresAt":%q}`, more, time.Now().AddDate(0, 0, days).Format(time.RFC3339))
	}

	// The same name for a policy of the server and one of the project: they are two.
	f.refused(boss, "PUT", "/api/v1/policies/rule", rego("no"), 403, "forbidden")
	if g := call[api.Policy](f, secure, "PUT", "/api/v1/policies/rule", rego("no"), 200); !g.Global {
		t.Errorf("%+v", g)
	}
	if r := call[api.PolicyResult](f, secure, "GET", z, "", 200); r.Passed || len(r.Global) != 1 || !r.Violations[0].Global {
		t.Errorf("a project without policies: %+v", r)
	}
	call[api.Policy](f, boss, "PUT", "/api/v1/projects/web/policies/rule", rego("no"), 200)
	if l := call[api.PolicyList](f, boss, "GET", "/api/v1/projects/web/policies", "", 200); len(l.Items) != 2 || !l.Items[0].Global || l.Items[1].Global {
		t.Errorf("%+v", l)
	}
	f.refused(boss, "POST", exceptions, accept(`"global":true,`, 1), 403, "forbidden")
	own := call[api.Exception](f, boss, "POST", exceptions, accept("", 1), 201)
	if own.Reason != "later" || own.CreatedBy != "boss" || own.Expired || own.Target != "" {
		t.Errorf("%+v", own)
	}
	if r := call[api.PolicyResult](f, boss, "GET", x, "", 200); r.Passed || r.Violations[0].Exception != nil && r.Violations[1].Exception != nil {
		t.Errorf("the exception of the project counts for the server: %+v", r)
	}
	global := call[api.Exception](f, secure, "POST", exceptions, accept(`"global":true,"target":"x",`, 2), 201)
	if r := call[api.PolicyResult](f, boss, "GET", x, "", 200); !r.Passed || len(r.Violations) != 2 || r.Violations[0].Exception == nil || r.Violations[1].Exception == nil {
		t.Errorf("both accepted: %+v", r)
	}
	if r := call[api.PolicyResult](f, boss, "GET", y, "", 200); r.Passed {
		t.Errorf("another target: %+v", r)
	}
	if r := call[api.PolicyResult](f, boss, "POST", x, rego("no"), 200); r.Passed {
		t.Errorf("the exceptions count for a policy that is only tried: %+v", r)
	}

	for _, body := range []string{accept("", 0), accept("", 400), accept(`"target":"nope",`, 1), strings.Replace(accept("", 1), "rule", "nope", 1),
		strings.Replace(accept("", 1), " later ", " ", 1), strings.Replace(accept("", 1), `"no"`, `""`, 1), `[]`} {
		if w := send(f.srv, boss, "POST", exceptions, body); w.Code != 400 && w.Code != 404 {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	f.srv.now = func() time.Time { return time.Now().Add(36 * time.Hour) }
	if r := call[api.PolicyResult](f, boss, "GET", x, "", 200); r.Passed {
		t.Errorf("expired: %+v", r)
	}
	if l := call[api.ExceptionList](f, boss, "GET", exceptions, "", 200); len(l.Items) != 2 || l.Items[0].ID != global.ID || l.Items[0].Expired || !l.Items[1].Expired {
		t.Errorf("%+v", l)
	}
	f.srv.now = time.Now
	call[none](f, boss, "DELETE", exceptions+"/"+global.ID, "", 204)
	f.refused(boss, "DELETE", exceptions+"/"+global.ID, "", 404, "not_found")

	// Another policy with the same name does not get the exceptions of the old one.
	call[none](f, boss, "DELETE", "/api/v1/projects/web/policies/rule", "", 204)
	call[none](f, secure, "DELETE", "/api/v1/policies/rule", "", 204)
	call[api.Policy](f, boss, "PUT", "/api/v1/projects/web/policies/rule", rego("no"), 200)
	if r := call[api.PolicyResult](f, boss, "GET", x, "", 200); r.Passed {
		t.Errorf("a new policy: %+v", r)
	}
	es, err := f.store.ListAudit(ctx, p.ID, 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range es {
		found = found || e.Action == "exception.create" && e.Details["reason"] == "later" && e.Details["policy"] == "rule"
	}
	if !found {
		t.Error("the exceptions are not in the audit")
	}
}
