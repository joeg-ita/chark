package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/image"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/testutil"
	"github.com/joeg-ita/chark/pkg/api"
)

const gitScan = `{"git":{"url":"https://github.com/a/demo.git","ref":"main"}}`

// member creates a user with a role on the project and returns a session.
func (f *fixture) member(p store.Project, name string, role authz.ProjectRole) string {
	f.t.Helper()
	if err := f.store.SetMember(ctx, p.ID, f.user(name, "").ID, role); err != nil {
		f.t.Fatal(err)
	}
	return f.login(name)
}

// finish makes the oldest waiting scan succeed, or fail without a result.
func finish(t *testing.T, st store.Store, result bool) {
	t.Helper()
	now := time.Now()
	if _, err := st.ClaimScan(ctx, "lease", now.Add(time.Hour), now, 0); err != nil {
		t.Fatal(err)
	}
	o := store.ScanOutcome{Status: store.Failed, Error: "it went wrong"}
	if result {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if err := errors.Join(json.NewEncoder(gz).Encode(testutil.SampleScan()), gz.Close()); err != nil {
			t.Fatal(err)
		}
		o = store.ScanOutcome{Status: store.Succeeded, Result: buf.Bytes(), GitCommit: strings.Repeat("a", 40)}
	}
	if err := st.FinishScan(ctx, "lease", o, now); err != nil {
		t.Fatal(err)
	}
}

type part struct{ name, content string }

func (f *fixture) post(token, path string, body io.Reader, contentType string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, body)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	f.srv.ServeHTTP(w, r)
	return w
}

func (f *fixture) upload(token string, parts ...part) *httptest.ResponseRecorder {
	f.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		w, err := mw.CreateFormFile(p.name, "x")
		if err != nil {
			f.t.Fatal(err)
		}
		if _, err := io.WriteString(w, p.content); err != nil {
			f.t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		f.t.Fatal(err)
	}
	return f.post(token, "/api/v1/projects/web/scans", &buf, mw.FormDataContentType())
}

func (f *fixture) uploads() int {
	f.t.Helper()
	es, err := os.ReadDir(filepath.Join(f.srv.Jobs.DataDir, "uploads"))
	if err != nil {
		f.t.Fatal(err)
	}
	return len(es)
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder, status int) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != status {
		t.Fatalf("%d, want %d: %v\n%s", w.Code, status, err, w.Body)
	}
	return out
}

func TestGitScan(t *testing.T) {
	f := setup(t)
	p := f.project("web")
	ada, bob, boss := f.member(p, "ada", authz.Scanner), f.member(p, "bob", authz.Scanner), f.member(p, "boss", authz.ProjectAdmin)
	const scans = "/api/v1/projects/web/scans"

	w := send(f.srv, ada, "POST", scans, `{"git":{"url":"https://github.com/a/demo.git","ref":"main"},"options":{"maxDepth":2,"exclude":["x"]}}`)
	sc := decode[api.Scan](t, w, 202)
	if sc.Status != "queued" || sc.Target != "demo" || sc.Git.Ref != "main" || *sc.Options.MaxDepth != 2 || sc.CreatedBy.Name != "ada" ||
		w.Header().Get("Location") != scans+"/"+sc.ID {
		t.Errorf("scan %+v, headers %v", sc, w.Header())
	}
	one := scans + "/" + sc.ID
	f.refused(ada, "GET", one+"/reports/table", "", 409, "scan_active")
	f.refused(boss, "DELETE", one, "", 409, "scan_active")
	f.refused(bob, "POST", one+"/cancel", "", 403, "forbidden") // not theirs
	if got := call[api.Scan](f, ada, "POST", one+"/cancel", "", 200); got.Status != "canceled" {
		t.Errorf("canceled: %+v", got)
	}
	f.refused(boss, "POST", one+"/cancel", "", 409, "scan_finished")
	f.refused(ada, "GET", one+"/reports/table", "", 409, "no_result")

	second := call[api.Scan](f, bob, "POST", scans, gitScan, 202)
	call[api.Scan](f, boss, "POST", scans+"/"+second.ID+"/cancel", "", 200)

	third := call[api.Scan](f, ada, "POST", scans, gitScan, 202)
	finish(t, f.store, true)
	if got := call[api.Scan](f, bob, "GET", scans+"/"+third.ID, "", 200); got.Status != "succeeded" || got.Git.Commit == "" || got.FinishedAt == nil {
		t.Errorf("finished: %+v", got)
	}
	for format, ct := range map[string]string{"cyclonedx-json": "application/json", "cyclonedx-xml": "application/xml", "table": "text/plain; charset=utf-8", "html": "text/html; charset=utf-8"} {
		w := send(f.srv, ada, "GET", scans+"/"+third.ID+"/reports/"+format, "")
		if w.Code != 200 || w.Header().Get("Content-Type") != ct || !strings.Contains(w.Body.String(), "log4j-core") ||
			!strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: %d %v", format, w.Code, w.Header())
		}
	}
	if w := send(f.srv, ada, "GET", scans+"/"+third.ID+"/reports/pqc?profile=cnsa2,bsi-tr-02102", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "bsi-tr-02102: ") || strings.Contains(w.Body.String(), "nist-ir8547") {
		t.Errorf("profiles: %d %s", w.Code, w.Body)
	}
	f.refused(ada, "GET", scans+"/"+third.ID+"/reports/pqc?profile=nope", "", 400, "invalid_request")
	f.refused(ada, "GET", scans+"/"+third.ID+"/reports/openvex-json", "", 409, "no_result")
	f.refused(ada, "GET", scans+"/"+third.ID+"/reports/nope", "", 404, "not_found")

	if d := call[api.ScanDiff](f, ada, "GET", scans+"/"+third.ID+"/diff/"+third.ID, "", 200); d.From != third.ID || d.To != third.ID || len(d.Components) != 0 || len(d.Notes) == 0 {
		t.Errorf("diff = %+v", d)
	}
	f.refused(ada, "GET", scans+"/"+third.ID+"/diff/"+sc.ID, "", 409, "no_result")
	f.refused(ada, "GET", scans+"/"+second.ID+"/diff/"+third.ID, "", 409, "no_result")

	simulate := scans + "/" + third.ID + "/simulate"
	if r := call[api.Simulation](f, bob, "POST", simulate, `{"upgrades":[{"component":"com.example:web","version":"99.0"}],"suggest":["pqc"],"severity":"high"}`, 200); r.Scan != third.ID || len(r.Upgrades) != 1 || r.Upgrades[0].To != "99.0" || !r.Upgrades[0].Major {
		t.Errorf("simulation = %+v", r)
	}
	many := `{"upgrades":[` + strings.TrimSuffix(strings.Repeat(`{"component":"a","version":"1"},`, 501), ",") + `]}`
	for _, bad := range []string{`{}`, `{"suggest":["all"]}`, `{"suggest":["pqc"],"severity":"urgent"}`, `{"upgrades":[{"component":"none","version":"1"}]}`, `{"upgrades":[{"component":"web","version":"0.9"}]}`,
		`{"upgrades":[{"component":"log4j-core","version":"99.0"}]}`, many} { // log4j is a copy inside web
		f.refused(ada, "POST", simulate, bad, 400, "invalid_request")
	}
	f.refused(ada, "POST", scans+"/"+sc.ID+"/simulate", `{"suggest":["pqc"]}`, 409, "no_result")

	page := call[api.ScanList](f, ada, "GET", scans+"?limit=2", "", 200)
	if len(page.Items) != 2 || page.Items[0].ID != third.ID || page.NextCursor == "" {
		t.Errorf("page = %+v", page)
	}
	if last := call[api.ScanList](f, ada, "GET", scans+"?limit=2&cursor="+page.NextCursor, "", 200); len(last.Items) != 1 || last.Items[0].ID != sc.ID {
		t.Errorf("last page = %+v", last)
	}
	f.refused(ada, "GET", scans+"?cursor=eA", "", 400, "invalid_request")
	call[none](f, boss, "DELETE", scans+"/"+third.ID, "", 204)
	f.refused(ada, "GET", scans+"/"+third.ID, "", 404, "not_found")

	es, err := f.store.ListAudit(ctx, p.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, e := range es {
		count[e.Action]++
	}
	if count["scan.create"] != 3 || count["scan.cancel"] != 2 || count["scan.delete"] != 1 || count["request.denied"] != 1 {
		t.Errorf("audit = %v", count)
	}
}

func TestImageScan(t *testing.T) {
	f := setup(t)
	f.srv.Jobs.Queue = 100
	p := f.project("web")
	ada := f.member(p, "ada", authz.Scanner)
	const scans = "/api/v1/projects/web/scans"
	sc := call[api.Scan](f, ada, "POST", scans, `{"image":{"ref":"ghcr.io/acme/shop:1.2"},"options":{"platform":"linux/arm64"}}`, 202)
	if sc.Kind != "image" || sc.Image == nil || sc.Image.Ref != "ghcr.io/acme/shop:1.2" || sc.Git != nil || sc.Name != "shop:1.2" || sc.Target != "shop-image" || sc.Options.Platform != "linux/arm64" {
		t.Errorf("scan %+v", sc)
	}
	// The next version is the same target.
	if sc := call[api.Scan](f, ada, "POST", scans, `{"image":{"ref":"ghcr.io/acme/shop:1.3"}}`, 202); sc.Target != "shop-image" {
		t.Errorf("target %s", sc.Target)
	}
	if sc := call[api.Scan](f, ada, "POST", scans, `{"image":{"ref":"alpine"},"target":"base"}`, 202); sc.Target != "base" || sc.Image.Ref != "docker.io/library/alpine:latest" {
		t.Errorf("scan %+v", sc)
	}
	for _, body := range []string{`{"image":{"ref":""}}`, `{"image":{"ref":"https://ghcr.io/a"}}`, `{"image":{"ref":"quay.io/a/b"}}`, `{"image":{"ref":"alpine"},"git":{"url":"https://github.com/a/b"}}`,
		`{"image":{"ref":"alpine"},"options":{"platform":"arm64"}}`, `{"image":{"ref":"alpine"},"target":"A b"}`, `{"image":{"ref":"alpine"},"options":{"maxDepth":99}}`} {
		f.refused(ada, "POST", scans, body, 400, "invalid_request")
	}
	es, err := f.store.ListAudit(ctx, p.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(es, func(e store.AuditEvent) bool { return e.Details["image"] == "ghcr.io/acme/shop:1.2" }) {
		t.Errorf("audit %+v", es)
	}
	f.srv.Jobs.Images = image.NewFetcher(image.Config{})
	f.refused(ada, "POST", scans, `{"image":{"ref":"alpine"}}`, 409, "not_configured")
}

func TestInvalidScans(t *testing.T) {
	f := setup(t)
	ada := f.member(f.project("web"), "ada", authz.Scanner)
	const scans = "/api/v1/projects/web/scans"
	for _, body := range []string{
		`{}`, `{"git":{"url":"http://github.com/a"}}`, `{"git":{"url":"file:///etc/passwd"}}`, `{"git":{"url":"https://u:hunter2@github.com/a"}}`,
		`{"git":{"url":"https://github.com/a","ref":"-x"}}`, `{"git":{"url":"https://github.com/.."}}`,
		`{"git":{"url":"https://github.com/a"},"options":{"maxDepth":9}}`, `{"git":{"url":"https://github.com/a"},"options":{"exclude":["["]}}`,
		`{"git":{"url":"https://github.com/a"},"options":{"maxFileSize":-1}}`, `{"git":{"url":"https://github.com/a"},"options":{"timeoutSeconds":999999}}`, `{"git":{"url":"https://github.com/a"},"options":{"asOf":"2999-01-01T00:00:00Z"}}`,
		`{"git":{"url":"https://github.com/a"},"path":"/etc"}`, `{"target":"A","git":{"url":"https://github.com/a"}}`,
	} {
		if p := call[api.Problem](f, ada, "POST", scans, body, 400); strings.Contains(p.Detail, "hunter2") {
			t.Errorf("%s: %+v", body, p)
		}
	}
	if w := f.post(ada, scans, strings.NewReader("x"), "text/plain"); w.Code != 415 {
		t.Errorf("text: %d", w.Code)
	}
	for range 3 { // the queue of the test server
		call[api.Scan](f, ada, "POST", scans, gitScan, 202)
	}
	w := send(f.srv, ada, "POST", scans, gitScan)
	if p := decode[api.Problem](t, w, 429); p.Code != "queue_full" || w.Header().Get("Retry-After") != "30" {
		t.Errorf("full queue: %+v %v", p, w.Header())
	}
}

func TestProjectQueue(t *testing.T) {
	f := setup(t)
	f.srv.Jobs.ProjectQueue = 1
	ada, bob := f.member(f.project("web"), "ada", authz.Scanner), f.member(f.project("api"), "bob", authz.Scanner)
	call[api.Scan](f, ada, "POST", "/api/v1/projects/web/scans", gitScan, 202)
	w := send(f.srv, ada, "POST", "/api/v1/projects/web/scans", gitScan)
	if p := decode[api.Problem](t, w, 429); p.Code != "queue_full" || !strings.Contains(p.Detail, "this project") || w.Header().Get("Retry-After") == "" {
		t.Errorf("full: %+v", p)
	}
	call[api.Scan](f, bob, "POST", "/api/v1/projects/api/scans", gitScan, 202)
}

func TestUploadScan(t *testing.T) {
	f := setup(t)
	ada := f.member(f.project("web"), "ada", authz.Scanner)
	request := part{"request", `{"name":"app.jar","kind":"file","options":{"timeoutSeconds":5}}`}
	sc := decode[api.Scan](t, f.upload(ada, request, part{"artifact", "hello"}), 202)
	if sc.Size != 5 || sc.SHA256 != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" || sc.Kind != "file" || sc.Git != nil || f.uploads() != 1 {
		t.Errorf("scan = %+v, %d uploads", sc, f.uploads())
	}
	call[api.Scan](f, ada, "POST", "/api/v1/projects/web/scans/"+sc.ID+"/cancel", "", 200)
	if f.uploads() != 0 {
		t.Error("the upload of a canceled scan was left")
	}
	artifact := part{"artifact", "hello"}
	for name, c := range map[string]struct {
		parts  []part
		status int
	}{
		"nothing":         {nil, 400},
		"artifact first":  {[]part{artifact, request}, 400},
		"no artifact":     {[]part{request}, 400},
		"one part more":   {[]part{request, artifact, artifact}, 400},
		"not JSON":        {[]part{{"request", "x"}, artifact}, 400},
		"unknown field":   {[]part{{"request", `{"name":"a","kind":"file","path":"/etc"}`}, artifact}, 400},
		"invalid target":  {[]part{{"request", `{"name":"a","target":"A b","kind":"file"}`}, artifact}, 400},
		"no slug":         {[]part{{"request", `{"name":"日本","kind":"file"}`}, artifact}, 400},
		"path":            {[]part{{"request", `{"name":"../a","kind":"file"}`}, artifact}, 400},
		"no name":         {[]part{{"request", `{"kind":"file"}`}, artifact}, 400},
		"unknown kind":    {[]part{{"request", `{"name":"a","kind":"git"}`}, artifact}, 400},
		"invalid options": {[]part{{"request", `{"name":"a","kind":"file","options":{"maxDepth":99}}`}, artifact}, 400},
		"too large":       {[]part{request, {"artifact", strings.Repeat("x", 1001)}}, 413},
		"much too large":  {[]part{request, {"artifact", strings.Repeat("x", 3<<20)}}, 413},
	} {
		if w := f.upload(ada, c.parts...); w.Code != c.status {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	const scans = "/api/v1/projects/web/scans"
	cut := "--b\r\nContent-Disposition: form-data; name=\"request\"\r\n\r\n" + `{"name":"a","kind":"file"}` +
		"\r\n--b\r\nContent-Disposition: form-data; name=\"artifact\"\r\n\r\nhel"
	if w := f.post(ada, scans, strings.NewReader(cut), "multipart/form-data; boundary=b"); w.Code != 400 {
		t.Errorf("interrupted: %d %s", w.Code, w.Body)
	}
	if w := f.post(ada, scans, strings.NewReader(cut), "multipart/form-data"); w.Code != 400 {
		t.Errorf("no boundary: %d %s", w.Code, w.Body)
	}
	if f.uploads() != 0 {
		t.Errorf("%d refused uploads were left", f.uploads())
	}
	f.srv.Jobs.MaxTotal = 0
	w := f.upload(ada, request, artifact)
	if p := decode[api.Problem](t, w, 503); p.Code != "storage_full" || w.Header().Get("Retry-After") == "" {
		t.Errorf("full disk: %+v", p)
	}
}

func TestGitCredentials(t *testing.T) {
	f := setup(t)
	p := f.project("web")
	boss := f.member(p, "boss", authz.ProjectAdmin)
	const creds, token = "/api/v1/projects/web/git-credentials", "ghp_topsecret"
	c := call[api.GitCredential](f, boss, "PUT", creds+"/GitHub.com", `{"token":"`+token+`"}`, 200)
	if c.Host != "github.com" || c.Username != "git" || c.CreatedBy != "boss" {
		t.Errorf("credential = %+v", c)
	}
	call[api.GitCredential](f, boss, "PUT", creds+"/git.corp:8443", `{"username":"bot","token":"`+token+`"}`, 200)
	w := send(f.srv, boss, "GET", creds, "")
	if l := decode[api.GitCredentialList](t, w, 200); len(l.Items) != 2 || l.Items[0].Host != "git.corp:8443" || strings.Contains(w.Body.String(), token) {
		t.Errorf("list = %s", w.Body)
	}
	for _, body := range []string{`{}`, `{"token":"a\nb"}`, `{"username":"a:b","token":"x"}`} {
		f.refused(boss, "PUT", creds+"/github.com", body, 400, "invalid_request")
	}
	f.refused(boss, "PUT", creds+"/a%20b", `{"token":"x"}`, 400, "invalid_request")
	f.refused(boss, "DELETE", creds+"/a%20b", "", 400, "invalid_request")
	call[none](f, boss, "DELETE", creds+"/GITHUB.com", "", 204)
	f.refused(boss, "DELETE", creds+"/github.com", "", 404, "not_found")

	stored, err := f.store.ListGitCredentials(ctx, p.ID)
	if err != nil || bytes.Contains(stored[0].Token, []byte(token)) {
		t.Errorf("stored in clear: %v", err)
	}
	es, err := f.store.ListAudit(context.Background(), p.ID, 0, 100)
	if err != nil || len(es) != 3 {
		t.Errorf("audit: %+v, %v", es, err)
	}
	if b, _ := json.Marshal(es); bytes.Contains(b, []byte(token)) || strings.Contains(f.log.String(), token) {
		t.Error("the token is in the audit or in the log")
	}
	f.srv.Jobs.Secrets = nil
	f.refused(boss, "PUT", creds+"/github.com", `{"token":"x"}`, 409, "not_configured")
}

// An upload can last longer than the timeouts of the server, as long as data keeps coming.
func TestSlowUpload(t *testing.T) {
	f := setup(t)
	ada := f.member(f.project("web"), "ada", authz.Scanner)
	srv := httptest.NewUnstartedServer(f.srv)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 300*time.Millisecond, 300*time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		err := mw.WriteField("request", `{"name":"a","kind":"file"}`)
		w, werr := mw.CreateFormFile("artifact", "a")
		for range 6 {
			if werr == nil {
				_, werr = io.WriteString(w, "x")
			}
			time.Sleep(100 * time.Millisecond)
		}
		pw.CloseWithError(errors.Join(err, werr, mw.Close()))
	}()
	req, err := http.NewRequest("POST", srv.URL+"/api/v1/projects/web/scans", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+ada)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sc api.Scan
	if err := json.NewDecoder(resp.Body).Decode(&sc); err != nil || resp.StatusCode != 202 || sc.Size != 6 {
		t.Errorf("%d %+v %v", resp.StatusCode, sc, err)
	}
}
