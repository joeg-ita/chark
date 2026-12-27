package server

import (
	"testing"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

// A project contains several repositories and artifacts, each with its scans.
func TestTargets(t *testing.T) {
	f := setup(t)
	f.srv.Jobs.Queue = 100
	p := f.project("web")
	ada, boss := f.member(p, "ada", authz.Scanner), f.member(p, "boss", authz.ProjectAdmin)
	const targets, scans = "/api/v1/projects/web/targets", "/api/v1/projects/web/scans"

	front := call[api.Target](f, boss, "POST", targets, `{"slug":"front","repository":{"url":"https://github.com/a/front.git","ref":"main"}}`, 201)
	if front.Name != "front" || front.Repository.Ref != "main" || front.LastScan != nil {
		t.Errorf("created: %+v", front)
	}
	f.refused(boss, "POST", targets, `{"slug":"front"}`, 409, "conflict")
	for _, body := range []string{`{"slug":"A"}`, `{"slug":""}`, `{"slug":"x","repository":{"url":"http://github.com/a"}}`, `{"slug":"x","repository":{"ref":"main"}}`} {
		f.refused(boss, "POST", targets, body, 400, "invalid_request")
	}

	scan := func(body, target, ref string) {
		t.Helper()
		if sc := call[api.Scan](f, ada, "POST", scans, body, 202); sc.Target != target || sc.Git.Ref != ref {
			t.Errorf("%s: target %q, ref %q", body, sc.Target, sc.Git.Ref)
		}
	}
	scan(`{"target":"front"}`, "front", "main")
	scan(`{"target":"front","git":{"ref":"v1"}}`, "front", "v1")
	scan(`{"git":{"url":"https://GitHub.com/a/front/"}}`, "front", "") // the same repository
	scan(`{"git":{"url":"https://github.com/a/Back.End","ref":"dev"}}`, "back-end", "dev")
	scan(`{"target":"mine","git":{"url":"https://github.com/b/front"}}`, "mine", "")
	if got := call[api.Target](f, ada, "GET", targets+"/back-end", "", 200); got.Repository.Ref != "" || got.LastScan.Status != "queued" {
		t.Errorf("added by a scan: %+v", got) // its ref was for that scan only
	}
	f.refused(ada, "POST", scans, `{"git":{"url":"https://github.com/c/front"}}`, 409, "conflict") // another "front"
	f.refused(ada, "POST", scans, `{"target":"front","git":{"url":"https://github.com/c/front"}}`, 409, "conflict")
	f.refused(ada, "POST", scans, `{"target":"nope"}`, 404, "not_found")

	// Uploads: by name, on a target of choice, on that of a repository.
	for request, want := range map[string]string{
		`{"name":"Shop 1.2.tar.gz","kind":"file"}`:                "shop-1-2",
		`{"name":"site.d","kind":"directory"}`:                    "site-d",
		`{"name":"app-1.0.jar","target":"shop","kind":"file"}`:    "shop",
		`{"name":"checkout","target":"front","kind":"directory"}`: "front",
	} {
		if sc := decode[api.Scan](t, f.upload(ada, part{"request", request}, part{"artifact", "x"}), 202); sc.Target != want {
			t.Errorf("%s: target %q", request, sc.Target)
		}
	}
	f.refused(ada, "POST", scans, `{"target":"shop"}`, 409, "conflict") // no repository

	if l := call[api.TargetList](f, ada, "GET", targets+"?limit=2", "", 200); len(l.Items) != 2 || l.Items[0].Slug != "back-end" || l.NextCursor == "" {
		t.Errorf("targets: %+v", l)
	} else if l = call[api.TargetList](f, ada, "GET", targets+"?cursor="+l.NextCursor, "", 200); len(l.Items) != 4 || l.NextCursor != "" {
		t.Errorf("other targets: %+v", l)
	}
	f.refused(ada, "GET", targets+"?limit=0", "", 400, "invalid_request")
	if l := call[api.ScanList](f, ada, "GET", scans+"?target=front", "", 200); len(l.Items) != 4 {
		t.Errorf("scans of front: %d", len(l.Items))
	}
	f.refused(ada, "GET", scans+"?target=nope", "", 404, "not_found")

	if got := call[api.Target](f, boss, "PATCH", targets+"/shop", `{"name":"Shop","repository":{"url":"https://github.com/a/shop"}}`, 200); got.Name != "Shop" || got.Repository == nil {
		t.Errorf("updated: %+v", got)
	}
	if got := call[api.Target](f, boss, "PATCH", targets+"/shop", `{"repository":{"url":""}}`, 200); got.Name != "Shop" || got.Repository != nil {
		t.Errorf("without repository: %+v", got)
	}
	for body, status := range map[string]int{`{"name":""}`: 400, `{"repository":{"url":"file:///x"}}`: 400, `{"slug":"x"}`: 400} {
		f.refused(boss, "PATCH", targets+"/shop", body, status, "invalid_request")
	}
	f.refused(boss, "PATCH", targets+"/nope", `{"name":"x"}`, 404, "not_found")
	f.refused(boss, "DELETE", targets+"/shop", "", 409, "scan_active")
	f.refused(ada, "DELETE", targets+"/shop", "", 403, "forbidden")
	sc := call[api.ScanList](f, ada, "GET", scans+"?target=shop", "", 200).Items[0]
	call[api.Scan](f, ada, "POST", scans+"/"+sc.ID+"/cancel", "", 200)
	call[none](f, boss, "DELETE", targets+"/shop", "", 204)
	f.refused(ada, "GET", scans+"/"+sc.ID, "", 404, "not_found")

	es, err := f.store.ListAudit(ctx, p.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, e := range es {
		count[e.Action]++
	}
	if count["target.create"] != 6 || count["target.update"] != 2 || count["target.delete"] != 1 || count["scan.create"] != 9 {
		t.Errorf("audit: %v", count)
	}
}

func TestSlugOf(t *testing.T) {
	long := "a123456789b123456789c123456789d123456789e123456789f123456789ab"
	for name, want := range map[string]string{"App.jar": "app", "x.tar.gz": "x", ".env": "env", "README": "readme", "---": "", "日本.jar": "", long + ".-.x": long, long + " b c": long} {
		if got := slugOf(store.KindFile, name); got != want {
			t.Errorf("%q: %q, want %q", name, got, want)
		}
	}
	if got := slugOf(store.KindDirectory, "v1.2"); got != "v1-2" {
		t.Errorf("directory: %q", got)
	}
}
