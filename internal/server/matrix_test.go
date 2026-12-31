package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/jobs"
	"github.com/joeg-ita/chark/internal/oidc/oidctest"
	"github.com/joeg-ita/chark/internal/store"
)

// Callers of the matrix.
const (
	anonymous   = "anonymous"
	badToken    = "bad token"
	noRole      = "user without roles"
	systemAdmin = "system-admin"
	secAdmin    = "security-admin"
	userAdmin   = "user-admin"
	auditor     = "auditor"
	admin       = "project-admin"
	scanner     = "scanner"
	viewer      = "viewer"
	scannerKey  = "scanner key"
	viewerKey   = "viewer key"
	otherAdmin  = "admin of another project"
	otherKey    = "key of another project"
)

var (
	users    = []string{noRole, systemAdmin, secAdmin, userAdmin, auditor, admin, scanner, viewer, otherAdmin}
	keys     = []string{scannerKey, viewerKey, otherKey}
	callers  = slices.Concat([]string{anonymous, badToken}, users, keys)
	anybody  = callers
	signedIn = slices.Concat(users, keys)
	// Who can see the project "web". For the others it does not exist.
	insiders = []string{systemAdmin, secAdmin, auditor, admin, scanner, viewer, scannerKey, viewerKey}
)

const regoPolicy = `{"rego":"package chark\ndeny contains \"x\" if false"}`

const vexDocument = `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.org/1","author":"Ada","timestamp":"2026-12-01T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2021-35042"},"products":[{"@id":"pkg:pypi/django"}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}`

// matrix says who can call each route. It is written by hand on purpose: the test compares
// it with what the server does, for every caller.
var matrix = map[string]struct {
	path, body string
	allowed    []string
}{
	"GET /healthz":              {"/healthz", "", anybody},
	"GET /readyz":               {"/readyz", "", anybody},
	"GET /api/v1/openapi.json":  {"/api/v1/openapi.json", "", anybody},
	"GET /api/v1/version":       {"/api/v1/version", "", anybody},
	"POST /api/v1/auth/login":   {"/api/v1/auth/login", `{"username":"target","password":"` + password + `"}`, anybody},
	"GET /api/v1/auth/oidc":     {"/api/v1/auth/oidc", "", anybody},
	"POST /api/v1/auth/oidc":    {"/api/v1/auth/oidc", "OIDC", anybody},
	"POST /api/v1/auth/logout":  {"/api/v1/auth/logout", "", users},
	"PUT /api/v1/auth/password": {"/api/v1/auth/password", `{"current":"` + password + `","new":"another long password"}`, users},
	"GET /api/v1/me":            {"/api/v1/me", "", signedIn},
	"GET /api/v1/plugins":       {"/api/v1/plugins", "", signedIn},

	"GET /api/v1/users":                                 {"/api/v1/users", "", []string{systemAdmin, userAdmin, auditor}},
	"POST /api/v1/users":                                {"/api/v1/users", `{"username":"new","password":"` + password + `"}`, []string{systemAdmin, userAdmin}},
	"GET /api/v1/users/{user}":                          {"/api/v1/users/target", "", []string{systemAdmin, userAdmin, auditor}},
	"PATCH /api/v1/users/{user}":                        {"/api/v1/users/target", `{"disabled":true}`, []string{systemAdmin, userAdmin}},
	"PUT /api/v1/users/{user}/password":                 {"/api/v1/users/target/password", `{"password":"another long password"}`, []string{systemAdmin, userAdmin}},
	"PUT /api/v1/users/{user}/oidc":                     {"/api/v1/users/target/oidc", "", []string{systemAdmin, userAdmin}},
	"PUT /api/v1/users/{user}/ldap":                     {"/api/v1/users/target/ldap", "", []string{systemAdmin, userAdmin}},
	"GET /api/v1/groups":                                {"/api/v1/groups", "", []string{systemAdmin, userAdmin, auditor}},
	"PUT /api/v1/groups/{group}":                        {"/api/v1/groups/ldap:new", `{"role":"auditor"}`, []string{systemAdmin}},
	"DELETE /api/v1/groups/{group}":                     {"/api/v1/groups/ldap:known", "", []string{systemAdmin}},
	"GET /api/v1/projects/{project}/groups":             {"/api/v1/projects/web/groups", "", []string{systemAdmin, auditor, admin}},
	"PUT /api/v1/projects/{project}/groups/{group}":     {"/api/v1/projects/web/groups/ldap:new", `{"role":"viewer"}`, []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/groups/{group}":  {"/api/v1/projects/web/groups/ldap:known", "", []string{systemAdmin, admin}},
	"PUT /api/v1/users/{user}/role":                     {"/api/v1/users/target/role", `{"role":"auditor"}`, []string{systemAdmin}},
	"DELETE /api/v1/users/{user}/role":                  {"/api/v1/users/target/role", "", []string{systemAdmin}},
	"GET /api/v1/projects":                              {"/api/v1/projects", "", signedIn},
	"POST /api/v1/projects":                             {"/api/v1/projects", `{"slug":"new","name":"New","admin":"target"}`, []string{systemAdmin}},
	"GET /api/v1/projects/{project}":                    {"/api/v1/projects/web", "", insiders},
	"PATCH /api/v1/projects/{project}":                  {"/api/v1/projects/web", `{"name":"x"}`, []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}":                 {"/api/v1/projects/web", "", []string{systemAdmin}},
	"GET /api/v1/search/components":                     {"/api/v1/search/components?name=x", "", signedIn},
	"GET /api/v1/search/crypto":                         {"/api/v1/search/crypto?name=x", "", signedIn},
	"GET /api/v1/search/vulnerabilities":                {"/api/v1/search/vulnerabilities?id=x", "", signedIn},
	"GET /api/v1/trust":                                 {"/api/v1/trust", "", signedIn},
	"GET /api/v1/audit":                                 {"/api/v1/audit", "", []string{systemAdmin, auditor}},
	"POST /api/v1/projects/{project}/archive":           {"/api/v1/projects/web/archive", "", []string{systemAdmin}},
	"POST /api/v1/projects/{project}/unarchive":         {"/api/v1/projects/web/unarchive", "", []string{systemAdmin}},
	"GET /api/v1/projects/{project}/members":            {"/api/v1/projects/web/members", "", []string{systemAdmin, auditor, admin}},
	"PUT /api/v1/projects/{project}/members/{user}":     {"/api/v1/projects/web/members/target", `{"role":"viewer"}`, []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/members/{user}":  {"/api/v1/projects/web/members/viewer", "", []string{systemAdmin, admin}},
	"GET /api/v1/projects/{project}/keys":               {"/api/v1/projects/web/keys", "", []string{systemAdmin, auditor, admin}},
	"POST /api/v1/projects/{project}/keys":              {"/api/v1/projects/web/keys", `{"name":"k","role":"viewer"}`, []string{systemAdmin, admin}},
	"POST /api/v1/projects/{project}/keys/{key}/rotate": {"/api/v1/projects/web/keys/KEY/rotate", `{}`, []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/keys/{key}":      {"/api/v1/projects/web/keys/KEY", "", []string{systemAdmin, admin}},

	"GET /api/v1/projects/{project}/git-credentials":           {"/api/v1/projects/web/git-credentials", "", []string{systemAdmin, auditor, admin}},
	"PUT /api/v1/projects/{project}/git-credentials/{host}":    {"/api/v1/projects/web/git-credentials/gitlab.com", `{"token":"x"}`, []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/git-credentials/{host}": {"/api/v1/projects/web/git-credentials/github.com", "", []string{systemAdmin, admin}},

	"GET /api/v1/projects/{project}/targets":             {"/api/v1/projects/web/targets", "", insiders},
	"POST /api/v1/projects/{project}/targets":            {"/api/v1/projects/web/targets", `{"slug":"new","repository":{"url":"https://github.com/a/new"}}`, []string{systemAdmin, admin}},
	"GET /api/v1/projects/{project}/targets/{target}":    {"/api/v1/projects/web/targets/x", "", insiders},
	"PATCH /api/v1/projects/{project}/targets/{target}":  {"/api/v1/projects/web/targets/x", `{"name":"y"}`, []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/targets/{target}": {"/api/v1/projects/web/targets/idle", "", []string{systemAdmin, admin}},

	"GET /api/v1/projects/{project}/webhooks":                   {"/api/v1/projects/web/webhooks", "", []string{systemAdmin, auditor, admin}},
	"PUT /api/v1/projects/{project}/webhooks/{name}":            {"/api/v1/projects/web/webhooks/new", `{"url":"https://a.example/"}`, []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/webhooks/{name}":         {"/api/v1/projects/web/webhooks/app", "", []string{systemAdmin, admin}},
	"POST /api/v1/projects/{project}/webhooks/{name}/test":      {"/api/v1/projects/web/webhooks/app/test", "", []string{systemAdmin, admin}},
	"GET /api/v1/projects/{project}/webhooks/{name}/deliveries": {"/api/v1/projects/web/webhooks/app/deliveries", "", []string{systemAdmin, auditor, admin}},

	"GET /api/v1/policies":           {"/api/v1/policies", "", signedIn},
	"PUT /api/v1/policies/{name}":    {"/api/v1/policies/new", regoPolicy, []string{systemAdmin, secAdmin}},
	"DELETE /api/v1/policies/{name}": {"/api/v1/policies/company", "", []string{systemAdmin, secAdmin}},

	"GET /api/v1/projects/{project}/exceptions":                {"/api/v1/projects/web/exceptions", "", insiders},
	"POST /api/v1/projects/{project}/exceptions":               {"/api/v1/projects/web/exceptions", `{"policy":"release","message":"x","reason":"y","expiresAt":"TOMORROW"}`, []string{systemAdmin, secAdmin, admin}},
	"DELETE /api/v1/projects/{project}/exceptions/{exception}": {"/api/v1/projects/web/exceptions/EXCEPTION", "", []string{systemAdmin, secAdmin, admin}},

	"GET /api/v1/projects/{project}/policies":           {"/api/v1/projects/web/policies", "", insiders},
	"PUT /api/v1/projects/{project}/policies/{name}":    {"/api/v1/projects/web/policies/new", regoPolicy, []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/policies/{name}": {"/api/v1/projects/web/policies/release", "", []string{systemAdmin, admin}},

	"GET /api/v1/projects/{project}/vex":               {"/api/v1/projects/web/vex", "", insiders},
	"GET /api/v1/projects/{project}/vex/{name}":        {"/api/v1/projects/web/vex/triage", "", insiders},
	"PUT /api/v1/projects/{project}/vex/{name}":        {"/api/v1/projects/web/vex/new", vexDocument, []string{systemAdmin, admin}},
	"GET /api/v1/projects/{project}/context":           {"/api/v1/projects/web/context", "", insiders},
	"GET /api/v1/projects/{project}/context/{name}":    {"/api/v1/projects/web/context/main", "", insiders},
	"PUT /api/v1/projects/{project}/context/{name}":    {"/api/v1/projects/web/context/new", contextDocument, []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/context/{name}": {"/api/v1/projects/web/context/main", "", []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/vex/{name}":     {"/api/v1/projects/web/vex/triage", "", []string{systemAdmin, admin}},

	"GET /api/v1/projects/{project}/scans":        {"/api/v1/projects/web/scans", "", insiders},
	"POST /api/v1/projects/{project}/scans":       {"/api/v1/projects/web/scans", gitScan, []string{systemAdmin, admin, scanner, scannerKey}},
	"GET /api/v1/projects/{project}/scans/{scan}": {"/api/v1/projects/web/scans/DONE", "", insiders},
	// The scan belongs to somebody else: a scanner can cancel only their own (TestGitScan).
	"POST /api/v1/projects/{project}/scans/{scan}/cancel":          {"/api/v1/projects/web/scans/WAITING/cancel", "", []string{systemAdmin, admin}},
	"DELETE /api/v1/projects/{project}/scans/{scan}":               {"/api/v1/projects/web/scans/DONE", "", []string{systemAdmin, admin}},
	"GET /api/v1/projects/{project}/scans/{scan}/reports/{format}": {"/api/v1/projects/web/scans/DONE/reports/spdx-json", "", insiders},
	"GET /api/v1/projects/{project}/scans/{scan}/policy":           {"/api/v1/projects/web/scans/DONE/policy", "", insiders},
	"POST /api/v1/projects/{project}/scans/{scan}/policy":          {"/api/v1/projects/web/scans/DONE/policy", regoPolicy, []string{systemAdmin, secAdmin, admin}},
	"POST /api/v1/projects/{project}/scans/{scan}/simulate":        {"/api/v1/projects/web/scans/DONE/simulate", `{"suggest":["pqc"]}`, insiders},
	"GET /api/v1/projects/{project}/scans/{scan}/diff/{base}":      {"/api/v1/projects/web/scans/DONE/diff/DONE", "", insiders},
}

var errRollback = errors.New("rollback")

func TestAuthorizationMatrix(t *testing.T) {
	f := setup(t)
	web, other := f.project("web"), f.project("other")
	f.user("target", "")
	idp := oidctest.New(t)
	provider := oidcConfig(idp)
	idp.As("1", "ada")
	if _, err := f.store.CreateUser(ctx, store.User{Username: "ada", Login: store.LoginOIDC, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	tokens := map[string]string{badToken: "chark_0000000000000000_" + strings.Repeat("0", 64)}
	for name, u := range map[string]struct {
		login   string
		global  authz.GlobalRole
		project store.Project
		role    authz.ProjectRole
	}{
		noRole:      {login: "plain"},
		systemAdmin: {login: "root", global: authz.SystemAdmin},
		secAdmin:    {login: "secure", global: authz.SecurityAdmin},
		userAdmin:   {login: "help", global: authz.UserAdmin},
		auditor:     {login: "audit", global: authz.Auditor},
		admin:       {login: "admin", project: web, role: authz.ProjectAdmin},
		scanner:     {login: "scanner", project: web, role: authz.Scanner},
		viewer:      {login: "viewer", project: web, role: authz.Viewer},
		otherAdmin:  {login: "other", project: other, role: authz.ProjectAdmin},
	} {
		id := f.user(u.login, u.global).ID
		if u.role != "" {
			if err := f.store.SetMember(ctx, u.project.ID, id, u.role); err != nil {
				t.Fatal(err)
			}
		}
		tokens[name] = f.login(u.login)
	}
	var keyID string
	for name, k := range map[string]struct {
		project store.Project
		role    authz.ProjectRole
	}{scannerKey: {web, authz.Scanner}, viewerKey: {web, authz.Viewer}, otherKey: {other, authz.Scanner}} {
		token, key, err := f.srv.Auth.CreateKey(ctx, f.store, k.project.ID, name, k.role, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		tokens[name] = token
		if name == viewerKey {
			keyID = key.ID
		}
	}

	known := store.Group{Source: store.LoginLDAP, Name: "known"}
	if err := errors.Join(f.store.SetGroupRole(ctx, known, authz.Auditor), f.store.SetGroupMember(ctx, web.ID, known, authz.Viewer)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetGitCredential(ctx, store.GitCredential{ProjectID: web.ID, Host: "github.com", Username: "git", Token: []byte{1}, UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	// Its address is not public: the trial message does not leave.
	sealed, err := f.srv.Jobs.SealWebhook(web.ID, "app", jobs.Destination{URL: "https://127.0.0.1:1/"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetWebhook(ctx, store.Webhook{ProjectID: web.ID, Name: "app", Host: "127.0.0.1:1", Sealed: sealed, Format: "slack", Threshold: "high", UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetPolicy(ctx, store.Policy{ProjectID: web.ID, Name: "release", Rego: "package chark\ndeny contains \"x\" if false", UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetPolicy(ctx, store.Policy{Name: "company", Rego: "package chark\ndeny contains \"x\" if false", UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	accepted, err := f.store.CreateException(ctx, store.Exception{ProjectID: web.ID, Policy: "release", Message: "x", Reason: "y", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetVEX(ctx, store.VEXDocument{ProjectID: web.ID, Name: "triage", Data: []byte(vexDocument), Statements: 1, UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetCryptoContext(ctx, store.CryptoContext{ProjectID: web.ID, Name: "main", Data: []byte(contextDocument), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	x, err := f.store.CreateTarget(ctx, store.Target{ProjectID: web.ID, Slug: "x", Name: "X", RepoURL: "https://github.com/a/x", RepoKey: "github.com/a/x", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.CreateTarget(ctx, store.Target{ProjectID: web.ID, Slug: "idle", Name: "Idle", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	var scans [2]string
	for i := range scans {
		sc, err := f.store.CreateScan(ctx, store.Scan{ProjectID: web.ID, CreatedByKind: authz.KindUser, CreatedByID: "gone", CreatedByName: "gone",
			CreatedAt: time.Now(), TargetID: x.ID, Name: "x", Kind: store.KindGit, GitURL: "https://github.com/a/x"}, store.Quota{Queue: 10})
		if err != nil {
			t.Fatal(err)
		}
		scans[i] = sc.ID
	}
	finish(t, f.store, true) // the first one
	ids := strings.NewReplacer("KEY", keyID, "EXCEPTION", accepted.ID, "TOMORROW", time.Now().Add(24*time.Hour).Format(time.RFC3339), "DONE", scans[0], "WAITING", scans[1])

	seen := 0
	for _, rt := range f.srv.routes {
		name := rt.method + " " + rt.path
		m, ok := matrix[name]
		if !ok {
			t.Errorf("%s is not in the matrix", name)
			continue
		}
		seen++
		// The key to change is not the one of the caller.
		path := ids.Replace(m.path)
		for _, who := range callers {
			// Each call runs in a transaction that is undone, so they do not affect each other.
			err := f.store.Tx(ctx, func(tx store.Store) error {
				body := ids.Replace(m.body)
				if body == "OIDC" {
					body = oidcLogin(t, idp)
				}
				w := send(newServerOIDC(t, tx, io.Discard, provider), tokens[who], rt.method, path, body)
				want := 403
				switch {
				case slices.Contains(m.allowed, who):
					want = max(rt.status, 200)
				case who == anonymous || who == badToken:
					want = 401
				case rt.access == accessProject && !slices.Contains(insiders, who):
					want = 404
				}
				if w.Code != want {
					t.Errorf("%s as %s: %d, want %d: %s", name, who, w.Code, want, w.Body)
				}
				f.checkContract(rt, w.Code, w.Header().Get("Content-Type"), w.Body.Bytes())
				return errRollback
			})
			if !errors.Is(err, errRollback) {
				t.Fatal(err)
			}
		}
	}
	if seen != len(matrix) {
		t.Errorf("the matrix has %d routes, the server %d", len(matrix), seen)
	}
}

// checkContract validates an answer against the OpenAPI document.
func (f *fixture) checkContract(rt route, status int, contentType string, body []byte) {
	f.t.Helper()
	var doc struct {
		Paths map[string]map[string]struct {
			Responses map[string]struct {
				Content map[string]any
			}
		}
	}
	if err := json.Unmarshal(f.srv.openAPI, &doc); err != nil {
		f.t.Fatal(err)
	}
	method := strings.ToLower(rt.method)
	op, ok := doc.Paths[rt.path][method]
	key := fmt.Sprint(status)
	if _, found := op.Responses[key]; !found {
		key = "default"
		ok = ok && status >= 400
	}
	if !ok {
		f.t.Errorf("%s %s: status %d is not documented", rt.method, rt.path, status)
		return
	}
	content := op.Responses[key].Content
	if len(content) == 0 {
		if len(body) != 0 {
			f.t.Errorf("%s %s: undocumented body %s", rt.method, rt.path, body)
		}
		return
	}
	if _, ok := content["*/*"]; ok { // a report: its formats have their own tests
		if len(body) == 0 || contentType == "" {
			f.t.Errorf("%s %s: empty report", rt.method, rt.path)
		}
		return
	}
	if _, ok := content[contentType]; !ok {
		f.t.Errorf("%s %s: content type %q is not documented", rt.method, rt.path, contentType)
		return
	}
	esc := strings.NewReplacer("~", "~0", "/", "~1", "{", "%7B", "}", "%7D")
	sch, err := f.schema.Compile("mem:///openapi.json#/paths/" + esc.Replace(rt.path) + "/" + method + "/responses/" + key + "/content/" + esc.Replace(contentType) + "/schema")
	if err != nil {
		f.t.Fatal(err)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	if err := sch.Validate(v); err != nil {
		f.t.Errorf("%s %s: %v\n%s", rt.method, rt.path, err, body)
	}
}

func TestOpenAPIDocument(t *testing.T) {
	f := setup(t)
	ids := map[string]bool{}
	n := 0
	var doc struct {
		OpenAPI    string
		Paths      map[string]map[string]struct{ OperationID string }
		Components struct{ Schemas map[string]any }
	}
	if err := json.Unmarshal(send(f.srv, "", "GET", "/api/v1/openapi.json", "").Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, ops := range doc.Paths {
		for _, op := range ops {
			n++
			ids[op.OperationID] = true
		}
	}
	if doc.OpenAPI != "3.1.0" || n != len(f.srv.routes) || len(ids) != n {
		t.Errorf("version %s, %d operations with %d IDs, %d routes", doc.OpenAPI, n, len(ids), len(f.srv.routes))
	}
	for name := range doc.Components.Schemas {
		if _, err := f.schema.Compile("mem:///openapi.json#/components/schemas/" + name); err != nil {
			t.Errorf("schema %s: %v", name, err)
		}
	}
}
