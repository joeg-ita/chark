package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/joeg-ita/chark/internal/authn"
	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/gitfetch"
	"github.com/joeg-ita/chark/internal/image"
	"github.com/joeg-ita/chark/internal/jobs"
	"github.com/joeg-ita/chark/internal/ldap"
	"github.com/joeg-ita/chark/internal/oidc"
	"github.com/joeg-ita/chark/internal/secrets"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/internal/store/pgtest"
	"github.com/joeg-ita/chark/internal/webhook"
	"github.com/joeg-ita/chark/pkg/api"
)

const password = "correct horse battery"

var ctx = context.Background()

type fixture struct {
	t      *testing.T
	store  store.Store
	log    bytes.Buffer
	srv    *Server
	schema *jsonschema.Compiler
}

func authConfig() authn.Config {
	c := authn.DefaultConfig()
	c.Password = authn.Params{Memory: 64, Time: 1, Threads: 1}
	c.UserAttempts = 3
	return c
}

func newServer(t *testing.T, st store.Store, log io.Writer) *Server {
	t.Helper()
	return newServerOIDC(t, st, log, oidc.Config{})
}

// nowhere is a directory where nobody answers.
var nowhere = ldap.Config{URL: "ldap://127.0.0.1:1", UserFilter: "(uid={username})", GroupFilter: "(member={dn})"}

var oidcNone oidc.Config

func newServerOIDC(t *testing.T, st store.Store, log io.Writer, provider oidc.Config) *Server {
	t.Helper()
	return newServerWith(t, st, log, provider, nowhere)
}

func newServerWith(t *testing.T, st store.Store, log io.Writer, provider oidc.Config, directory ldap.Config) *Server {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(log, nil))
	ac := authConfig()
	ac.OIDC = provider
	ac.LDAP = directory
	auth, err := authn.New(st, ac, logger)
	if err != nil {
		t.Fatal(err)
	}
	box, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	js, err := jobs.New(st, jobs.Config{DataDir: t.TempDir(), MaxUpload: 1000, MaxTotal: 10_000, Queue: 3, Timeout: time.Minute,
		Engine: config.Default(), Git: gitfetch.Config{Enabled: true}, Registries: image.Config{Enabled: true, AllowedHosts: []string{"docker.io", "ghcr.io"}}, NotifyBy: webhook.Config{Enabled: true}, Secrets: box}, logger)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Store: st, Auth: auth, Jobs: js, Logger: logger, MaxDepth: 8, LoginWindow: 15 * time.Minute, Web: true,
		Plugins:        []api.Plugin{{Name: "java", Kinds: []string{"cataloger"}, Active: true}},
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		Ready:          func(context.Context) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func setup(t *testing.T) *fixture {
	t.Helper()
	t.Parallel()
	f := &fixture{t: t, store: pgtest.Store(t), schema: jsonschema.NewCompiler()}
	f.srv = newServer(t, f.store, &f.log)
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(f.srv.openAPI))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.schema.AddResource("mem:///openapi.json", doc); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) user(name string, role authz.GlobalRole) store.User {
	f.t.Helper()
	hash, err := f.srv.Auth.HashPassword(password)
	if err != nil {
		f.t.Fatal(err)
	}
	u, err := f.store.CreateUser(ctx, store.User{Username: name, PasswordHash: hash, GlobalRole: role, CreatedAt: time.Now()})
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *fixture) login(name string) string {
	f.t.Helper()
	token, _, _, err := f.srv.Auth.Login(ctx, name, password, "test")
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

func (f *fixture) project(slug string) store.Project {
	f.t.Helper()
	p, err := f.store.CreateProject(ctx, store.Project{Slug: slug, Name: slug, CreatedAt: time.Now()})
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func send(h http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// call sends a request, checks the status and decodes the answer.
func call[T any](f *fixture, token, method, path, body string, status int) T {
	f.t.Helper()
	w := send(f.srv, token, method, path, body)
	var out T
	if w.Code != status {
		f.t.Fatalf("%s %s: %d, want %d: %s", method, path, w.Code, status, w.Body)
	}
	if w.Body.Len() > 0 {
		dec := json.NewDecoder(w.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&out); err != nil {
			f.t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	return out
}

type none struct{}

func (f *fixture) refused(token, method, path, body string, status int, code string) {
	f.t.Helper()
	if p := call[api.Problem](f, token, method, path, body, status); p.Code != code || p.Status != status || p.RequestID == "" {
		f.t.Errorf("%s %s: %+v, want code %s", method, path, p, code)
	}
}

func TestAdministrationFlow(t *testing.T) {
	f := setup(t)
	f.user("root", authz.SystemAdmin)
	login := call[api.LoginResponse](f, "", "POST", "/api/v1/auth/login", `{"username":"Root","password":"`+password+`"}`, 200)
	root := login.Token

	u := call[api.User](f, root, "POST", "/api/v1/users", `{"username":"Ada","password":"`+password+`"}`, 201)
	if u.Username != "ada" || u.GlobalRole != "" {
		t.Errorf("user = %+v", u)
	}
	call[api.User](f, root, "POST", "/api/v1/users", `{"username":"bob","password":"`+password+`","globalRole":"auditor"}`, 201)
	p := call[api.Project](f, root, "POST", "/api/v1/projects", `{"slug":"web","name":"Web","admin":"ada"}`, 201)
	call[api.Project](f, root, "POST", "/api/v1/projects", `{"slug":"api","name":"API"}`, 201)

	ada := f.login("ada")
	me := call[api.Me](f, ada, "GET", "/api/v1/me", "", 200)
	if me.Name != "ada" || len(me.Projects) != 1 || me.Projects[0] != (api.ProjectRole{Project: "web", Role: "project-admin"}) {
		t.Errorf("me = %+v", me)
	}
	if l := call[api.ProjectList](f, ada, "GET", "/api/v1/projects", "", 200); len(l.Items) != 1 || l.Items[0].ID != p.ID {
		t.Errorf("projects of ada = %+v", l)
	}
	if l := call[api.ProjectList](f, f.login("bob"), "GET", "/api/v1/projects", "", 200); len(l.Items) != 2 {
		t.Errorf("projects of the auditor = %+v", l)
	}
	got := call[api.Project](f, ada, "PATCH", "/api/v1/projects/web", `{"name":"Site","settings":{"exclude":["vendor/**"],"maxDepth":3,"disabledPlugins":["java"]}}`, 200)
	if got.Name != "Site" || *got.Settings.MaxDepth != 3 || got.Settings.Exclude[0] != "vendor/**" {
		t.Errorf("project = %+v", got)
	}
	call[api.Member](f, ada, "PUT", "/api/v1/projects/web/members/bob", `{"role":"scanner"}`, 200)
	if l := call[api.MemberList](f, ada, "GET", "/api/v1/projects/web/members", "", 200); len(l.Items) != 2 || l.Items[1].Role != "scanner" {
		t.Errorf("members = %+v", l)
	}
	call[none](f, ada, "DELETE", "/api/v1/projects/web/members/bob", "", 204)

	key := call[api.NewAPIKey](f, ada, "POST", "/api/v1/projects/web/keys", `{"name":"ci","role":"scanner","ttlSeconds":3600}`, 201)
	if key.Key.CreatedBy != "ada" || key.Key.ExpiresAt.Sub(key.Key.CreatedAt) != time.Hour {
		t.Errorf("key = %+v", key.Key)
	}
	if l := call[api.ProjectList](f, key.Token, "GET", "/api/v1/projects", "", 200); len(l.Items) != 1 || l.Items[0].Slug != "web" {
		t.Errorf("projects of the key = %+v", l)
	}
	next := call[api.NewAPIKey](f, ada, "POST", "/api/v1/projects/web/keys/"+key.Key.ID+"/rotate", `{}`, 201)
	call[api.Me](f, key.Token, "GET", "/api/v1/me", "", 200) // still in the grace period
	last := call[api.NewAPIKey](f, ada, "POST", "/api/v1/projects/web/keys/"+next.Key.ID+"/rotate", `{"graceSeconds":0}`, 201)
	f.refused(next.Token, "GET", "/api/v1/me", "", 401, "unauthenticated")
	f.refused(ada, "POST", "/api/v1/projects/web/keys/"+next.Key.ID+"/rotate", `{}`, 409, "key_inactive")
	call[none](f, ada, "DELETE", "/api/v1/projects/web/keys/"+last.Key.ID, "", 204)
	f.refused(last.Token, "GET", "/api/v1/me", "", 401, "unauthenticated")
	keys := send(f.srv, ada, "GET", "/api/v1/projects/web/keys", "").Body.String()
	for _, k := range []api.NewAPIKey{key, next, last} {
		if strings.Contains(keys, k.Token[len(k.Token)-64:]) || !strings.Contains(keys, k.Key.ID) {
			t.Errorf("list of keys: %s", keys)
		}
	}

	call[api.Project](f, root, "POST", "/api/v1/projects/web/archive", "", 200)
	f.refused(ada, "PATCH", "/api/v1/projects/web", `{"name":"x"}`, 409, "project_archived")
	call[api.Project](f, root, "POST", "/api/v1/projects/web/unarchive", "", 200)
	call[none](f, root, "DELETE", "/api/v1/projects/web", "", 204)
	f.refused(root, "GET", "/api/v1/projects/web", "", 404, "not_found")

	audit := call[api.AuditList](f, root, "GET", "/api/v1/audit?limit=200", "", 200)
	var actions []string
	for _, e := range audit.Items {
		actions = append(actions, e.Action)
		if e.RemoteAddr == "" || (e.ActorName == "" && e.Outcome == "success") {
			t.Errorf("event = %+v", e)
		}
	}
	for _, a := range []string{"auth.login", "user.create", "project.create", "project.update", "member.set", "member.remove",
		"key.create", "key.rotate", "key.revoke", "project.archive", "project.unarchive", "project.delete"} {
		if !strings.Contains(strings.Join(actions, " "), a) {
			t.Errorf("no event %s in %v", a, actions)
		}
	}
	all, _ := json.Marshal(audit)
	for _, secret := range []string{password, root, ada, key.Token, last.Token} {
		if bytes.Contains(all, []byte(secret)) || strings.Contains(f.log.String(), secret) {
			t.Errorf("secret %s in the audit or in the log", secret)
		}
	}
}

func TestUserAdministration(t *testing.T) {
	f := setup(t)
	f.user("root", authz.SystemAdmin)
	f.user("help", authz.UserAdmin)
	f.user("ada", "")
	root, help, ada := f.login("root"), f.login("help"), f.login("ada")

	f.refused(help, "POST", "/api/v1/users", `{"username":"x","password":"`+password+`","globalRole":"system-admin"}`, 403, "forbidden")
	f.refused(help, "PUT", "/api/v1/users/root/password", `{"password":"`+password+`"}`, 403, "forbidden")
	f.refused(help, "PATCH", "/api/v1/users/help", `{"disabled":false}`, 403, "forbidden")
	f.refused(help, "PUT", "/api/v1/users/help/role", `{"role":"system-admin"}`, 403, "forbidden")
	call[api.Me](f, root, "GET", "/api/v1/me", "", 200) // the refused reset did not end the session

	call[none](f, help, "PUT", "/api/v1/users/ada/password", `{"password":"another long password"}`, 204)
	f.refused(ada, "GET", "/api/v1/me", "", 401, "unauthenticated")
	if u := call[api.User](f, help, "PATCH", "/api/v1/users/ada", `{"disabled":true}`, 200); u.DisabledAt == nil {
		t.Errorf("user = %+v", u)
	}
	if u := call[api.User](f, help, "PATCH", "/api/v1/users/ada", `{"disabled":false}`, 200); u.DisabledAt != nil {
		t.Errorf("user = %+v", u)
	}
	for _, c := range [][3]string{{"PATCH", "", `{"disabled":true}`}, {"PUT", "/role", `{"role":"auditor"}`}, {"DELETE", "/role", ""}} {
		f.refused(root, c[0], "/api/v1/users/root"+c[1], c[2], 409, "last_system_admin")
	}
	if u := call[api.User](f, root, "PUT", "/api/v1/users/ada/role", `{"role":"system-admin"}`, 200); u.GlobalRole != "system-admin" {
		t.Errorf("user = %+v", u)
	}
	if u := call[api.User](f, root, "DELETE", "/api/v1/users/root/role", "", 200); u.GlobalRole != "" {
		t.Errorf("user = %+v", u)
	}
	f.refused(root, "GET", "/api/v1/users", "", 403, "forbidden") // from the next request

	denied := 0
	events, err := f.store.ListAudit(ctx, "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Outcome == store.OutcomeDenied && e.ActorName == "help" {
			denied++
		}
	}
	if denied != 4 {
		t.Errorf("%d denied requests recorded, want 4", denied)
	}
}

func TestOwnPasswordAndLogout(t *testing.T) {
	f := setup(t)
	f.user("ada", "")
	a, b := f.login("ada"), f.login("ada")
	call[none](f, a, "POST", "/api/v1/auth/logout", "", 204)
	f.refused(a, "GET", "/api/v1/me", "", 401, "unauthenticated")
	f.refused(b, "PUT", "/api/v1/auth/password", `{"current":"wrong password","new":"another long password"}`, 400, "invalid_request")
	f.refused(b, "PUT", "/api/v1/auth/password", `{"current":"`+password+`","new":"short"}`, 400, "invalid_request")
	call[none](f, b, "PUT", "/api/v1/auth/password", `{"current":"`+password+`","new":"another long password"}`, 204)
	f.refused(b, "GET", "/api/v1/me", "", 401, "unauthenticated")
}

func TestLoginLimit(t *testing.T) {
	f := setup(t)
	f.user("ada", "")
	for range 3 {
		w := send(f.srv, "", "POST", "/api/v1/auth/login", `{"username":"ada","password":"wrong password"}`)
		if w.Code != 401 || w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%d %v", w.Code, w.Header())
		}
	}
	w := send(f.srv, "", "POST", "/api/v1/auth/login", `{"username":"ada","password":"`+password+`"}`)
	if w.Code != 429 || w.Header().Get("Retry-After") != "900" {
		t.Errorf("over the limit: %d %v", w.Code, w.Header())
	}
}

func TestPages(t *testing.T) {
	f := setup(t)
	f.user("root", authz.SystemAdmin)
	for _, n := range []string{"a", "b", "c"} {
		f.user(n, "")
		f.project("p-" + n)
	}
	root := f.login("root")
	walk := func(path string, page func(string) (int, string)) int {
		total, cursor := 0, ""
		for range 20 {
			n, next := page(path + "?limit=2&cursor=" + cursor)
			total += n
			if n > 2 {
				t.Errorf("%s: %d items", path, n)
			}
			if next == "" {
				return total
			}
			cursor = next
		}
		t.Errorf("%s: the pages never end", path)
		return total
	}
	users := walk("/api/v1/users", func(p string) (int, string) {
		l := call[api.UserList](f, root, "GET", p, "", 200)
		return len(l.Items), l.NextCursor
	})
	projects := walk("/api/v1/projects", func(p string) (int, string) {
		l := call[api.ProjectList](f, root, "GET", p, "", 200)
		return len(l.Items), l.NextCursor
	})
	for range 4 {
		f.login("root")
	}
	events := walk("/api/v1/audit", func(p string) (int, string) {
		l := call[api.AuditList](f, root, "GET", p, "", 200)
		return len(l.Items), l.NextCursor
	})
	if users != 4 || projects != 3 || events != 5 {
		t.Errorf("%d users, %d projects, %d events", users, projects, events)
	}
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "cursor=!", "cursor=eA"} { // eA = x
		f.refused(root, "GET", "/api/v1/audit?"+q, "", 400, "invalid_request")
	}
	f.refused(root, "GET", "/api/v1/users?limit=x", "", 400, "invalid_request")
	f.refused(root, "GET", "/api/v1/projects?limit=x", "", 400, "invalid_request")

	call[api.Project](f, root, "PATCH", "/api/v1/projects/p-a", `{"name":"x"}`, 200)
	if l := call[api.AuditList](f, root, "GET", "/api/v1/audit?project=p-a", "", 200); len(l.Items) != 1 || l.Items[0].Action != "project.update" {
		t.Errorf("events of a project = %+v", l)
	}
	f.refused(root, "GET", "/api/v1/audit?project=nope", "", 404, "not_found")
}

func TestInvalidRequests(t *testing.T) {
	f := setup(t)
	f.user("root", authz.SystemAdmin)
	f.project("web")
	root := f.login("root")
	const pw = `"password":"` + password + `"`
	for _, c := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"POST", "/users", `{"username":"x",` + pw + `,"admin":true}`, 400, "invalid_request"},
		{"POST", "/users", `{"username":"x"`, 400, "invalid_request"},
		{"POST", "/users", `{"username":"x",` + pw + `}{}`, 400, "invalid_request"},
		{"POST", "/users", `{"username":"a b",` + pw + `}`, 400, "invalid_request"},
		{"POST", "/users", `{"username":"x","password":"short"}`, 400, "invalid_request"},
		{"POST", "/users", `{"username":"x",` + pw + `,"globalRole":"king"}`, 400, "invalid_request"},
		{"POST", "/users", `{"username":"root",` + pw + `}`, 409, "conflict"},
		{"POST", "/users", `{"username":"` + strings.Repeat("x", maxBody) + `"}`, 413, "too_large"},
		{"POST", "/users", "", 415, "unsupported_media_type"},
		{"PATCH", "/users/root", `{}`, 400, "invalid_request"},
		{"PATCH", "/users/nobody", `{"disabled":true}`, 404, "not_found"},
		{"GET", "/users/nobody", "", 404, "not_found"},
		{"PUT", "/users/root/role", `{"role":"king"}`, 400, "invalid_request"},
		{"PUT", "/users/root/password", `{"password":"short"}`, 400, "invalid_request"},
		{"POST", "/projects", `{"slug":"web","name":"x"}`, 409, "conflict"},
		{"POST", "/projects", `{"slug":"../x","name":"x"}`, 400, "invalid_request"},
		{"POST", "/projects", `{"slug":"ok","name":"x","admin":"nobody"}`, 404, "not_found"},
		{"GET", "/projects/ok", "", 404, "not_found"}, // the previous one left nothing behind
		{"DELETE", "/projects/nope", "", 404, "not_found"},
		{"POST", "/projects/nope/archive", "", 404, "not_found"},
		{"PATCH", "/projects/web", `{"name":""}`, 400, "invalid_request"},
		{"PATCH", "/projects/web", `{"settings":{"maxDepth":9}}`, 400, "invalid_request"},
		{"PATCH", "/projects/web", `{"settings":{"retentionDays":-1}}`, 400, "invalid_request"},
		{"PATCH", "/projects/web", `{"settings":{"retentionDays":36501}}`, 400, "invalid_request"},
		{"PATCH", "/projects/web", `{"settings":{"exclude":["["]}}`, 400, "invalid_request"},
		{"PATCH", "/projects/web", `{"settings":{"disabledPlugins":["nope"]}}`, 400, "invalid_request"},
		{"PATCH", "/projects/web", `{"settings":{"plugins":{}}}`, 400, "invalid_request"},
		{"PUT", "/projects/web/members/nobody", `{"role":"viewer"}`, 404, "not_found"},
		{"PUT", "/projects/web/members/root", `{"role":"king"}`, 400, "invalid_request"},
		{"DELETE", "/projects/web/members/root", "", 404, "not_found"},
		{"DELETE", "/projects/web/members/nobody", "", 404, "not_found"},
		{"POST", "/projects/web/keys", `{"name":"k","role":"project-admin"}`, 400, "invalid_request"},
		{"POST", "/projects/web/keys", `{"name":"k","role":"viewer","ttlSeconds":9223372036854775807}`, 400, "invalid_request"},
		{"POST", "/projects/web/keys", `{"name":"k","role":"viewer","ttlSeconds":-1}`, 400, "invalid_request"},
		{"POST", "/projects/web/keys/nope/rotate", `{"graceSeconds":-1}`, 400, "invalid_request"},
		{"POST", "/projects/web/keys/nope/rotate", `{"ttlSeconds":-1}`, 400, "invalid_request"},
		{"POST", "/projects/web/keys/nope/rotate", `{}`, 404, "not_found"},
		{"DELETE", "/projects/web/keys/nope", "", 404, "not_found"},
		{"GET", "/nope", "", 404, "not_found"},
		{"DELETE", "/users", "", 405, "method_not_allowed"},
	} {
		f.refused(root, c.method, "/api/v1"+c.path, c.body, c.status, c.code)
	}
	// Every handler with a body refuses one that is not JSON.
	for _, rt := range f.srv.routes {
		if rt.in != nil {
			path := strings.NewReplacer("{user}", "root", "{project}", "web", "{key}", "k").Replace(rt.path)
			f.refused(root, rt.method, path, "[", 400, "invalid_request")
		}
	}
	if allow := send(f.srv, root, "DELETE", "/api/v1/users", "").Header().Get("Allow"); !strings.Contains(allow, "POST") {
		t.Errorf("Allow = %q", allow)
	}
}

func TestHealthAndHeaders(t *testing.T) {
	f := setup(t)
	w := send(f.srv, "", "GET", "/healthz?token=in-the-query", "")
	if w.Code != 200 || w.Header().Get("X-Request-Id") == "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	if strings.Contains(f.log.String(), "in-the-query") || !strings.Contains(f.log.String(), "path=/healthz") {
		t.Errorf("log = %s", f.log.String())
	}
	call[api.Status](f, "", "GET", "/readyz", "", 200)
	f.srv.Ready = func(context.Context) error { return errors.New("host db.internal unreachable") }
	w = send(f.srv, "", "GET", "/readyz", "")
	if w.Code != 503 || strings.Contains(w.Body.String(), "db.internal") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

func TestInternalErrorsAreNotShown(t *testing.T) {
	f := setup(t)
	f.srv.mux.Handle("GET /panic", f.srv.handler(route{access: accessPublic, handle: func(*request) (any, error) { panic("secret detail") }}))
	f.srv.mux.Handle("GET /error", f.srv.handler(route{access: accessPublic, handle: func(*request) (any, error) { return nil, errors.New("secret detail") }}))
	for _, p := range []string{"/panic", "/error"} {
		w := send(f.srv, "", "GET", p, "")
		if w.Code != 500 || strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%s: %d %s", p, w.Code, w.Body)
		}
	}
	if strings.Count(f.log.String(), "secret detail") < 2 {
		t.Errorf("log = %s", f.log.String())
	}
}

func TestRemoteAddr(t *testing.T) {
	s := &Server{Options: Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	for _, c := range []struct{ remote, forwarded, want string }{
		{"192.0.2.1:5", "", "192.0.2.1"},
		{"192.0.2.1:5", "198.51.100.1", "192.0.2.1"}, // not a trusted proxy
		{"10.0.0.1:5", "198.51.100.1", "198.51.100.1"},
		{"10.0.0.1:5", "1.1.1.1, 198.51.100.1, 10.0.0.2", "198.51.100.1"}, // the first one is forged
		{"10.0.0.1:5", "garbage", "10.0.0.1"},
		{"10.0.0.1:5", "", "10.0.0.1"},
		{"[::1]:5", "", "::1"},
		{"socket", "", "socket"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.forwarded != "" {
			r.Header.Set("X-Forwarded-For", c.forwarded)
		}
		if got := s.remoteAddr(r); got != c.want {
			t.Errorf("%s, %q: %s, want %s", c.remote, c.forwarded, got, c.want)
		}
	}
}

func TestRoutesMustDeclareTheirAccess(t *testing.T) {
	const project = "/api/v1/projects/{project}"
	for name, rt := range map[string]route{
		"no access":                       {path: "/x"},
		"permission on a public route":    {path: "/x", access: accessPublic, perm: authz.UsersRead},
		"project without a permission":    {path: project, access: accessAny},
		"unknown server permission":       {path: "/x", access: accessServer, perm: "nope"},
		"server permission on a project":  {path: project, access: accessProject, perm: authz.UsersRead},
		"project permission without path": {path: "/x", access: accessProject, perm: authz.ProjectRead},
	} {
		if rt.check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
