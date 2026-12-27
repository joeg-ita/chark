package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/oidc"
	"github.com/joeg-ita/chark/internal/oidc/oidctest"
	"github.com/joeg-ita/chark/pkg/api"
)

func oidcConfig(idp *oidctest.Provider) oidc.Config {
	return oidc.Config{Issuer: idp.URL, ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret, UsernameClaim: "preferred_username", Scopes: []string{"profile"}}
}

// oidcLogin returns the body of a login as whoever the provider says.
func oidcLogin(t *testing.T, idp *oidctest.Provider) string {
	t.Helper()
	in := api.OIDCLoginRequest{Verifier: strings.Repeat("v", 43), Nonce: "n", RedirectURI: "http://127.0.0.1:1/callback"}
	in.Code = idp.Code(t, in)
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOIDC(t *testing.T) {
	f := setup(t)
	idp := oidctest.New(t)
	f.srv = newServerOIDC(t, f.store, &f.log, oidcConfig(idp))
	f.user("root", authz.SystemAdmin)
	f.user("bob", "")
	root, bob := f.login("root"), f.login("bob")
	const path = "/api/v1/auth/oidc"

	info := call[api.OIDC](f, "", "GET", path, "", 200)
	if info.ClientID != oidctest.ClientID || !strings.HasPrefix(info.AuthorizationEndpoint, idp.URL) || strings.Join(info.Scopes, " ") != "openid profile" {
		t.Errorf("%+v", info)
	}
	u := call[api.User](f, root, "POST", "/api/v1/users", `{"username":"ada","oidc":true}`, 201)
	if u.Login != "oidc" {
		t.Errorf("%+v", u)
	}
	f.refused(root, "POST", "/api/v1/users", `{"username":"eve","oidc":true,"password":"`+password+`"}`, 400, "invalid_request")
	f.refused(root, "POST", "/api/v1/users", `{"username":"eve"}`, 400, "invalid_request")

	idp.As("1", "ada")
	in := call[api.LoginResponse](f, "", "POST", path, oidcLogin(t, idp), 200)
	if me := call[api.Me](f, in.Token, "GET", "/api/v1/me", "", 200); in.Username != "ada" || me.Name != "ada" || me.ID != u.ID {
		t.Errorf("%+v, %+v", in, me)
	}
	f.refused(in.Token, "PUT", "/api/v1/auth/password", `{"current":"","new":"another long password"}`, 409, "conflict")
	f.refused("", "POST", path, `{"code":"x"}`, 400, "invalid_request")
	f.refused("", "POST", path, strings.Replace(oidcLogin(t, idp), `"code":"`, `"code":"x`, 1), 401, "unauthenticated")
	idp.As("2", "bob") // he has a password
	f.refused("", "POST", path, oidcLogin(t, idp), 403, "forbidden")

	if u := call[api.User](f, root, "PUT", "/api/v1/users/bob/oidc", "", 200); u.Login != "oidc" {
		t.Errorf("%+v", u)
	}
	f.refused(bob, "GET", "/api/v1/me", "", 401, "unauthenticated") // the sessions end
	f.refused("", "POST", "/api/v1/auth/login", `{"username":"bob","password":"`+password+`"}`, 401, "unauthenticated")
	in = call[api.LoginResponse](f, "", "POST", path, oidcLogin(t, idp), 200)
	call[none](f, root, "PUT", "/api/v1/users/bob/password", `{"password":"`+password+`"}`, 204)
	f.refused(in.Token, "GET", "/api/v1/me", "", 401, "unauthenticated")
	f.refused("", "POST", path, oidcLogin(t, idp), 403, "forbidden")
	f.login("bob")

	idp.Set(func(p *oidctest.Provider) { p.Down = true })
	f.refused("", "POST", path, `{"code":"x","verifier":"`+strings.Repeat("v", 43)+`","nonce":"n","redirectUri":"http://127.0.0.1:1/callback"}`, 503, "identity_provider_unavailable")
	if strings.Contains(f.log.String(), oidctest.ClientSecret) {
		t.Error("the secret is in the log")
	}
}

func TestOIDCNotConfigured(t *testing.T) {
	f := setup(t)
	f.user("root", authz.SystemAdmin)
	root := f.login("root")
	f.refused("", "GET", "/api/v1/auth/oidc", "", 409, "not_configured")
	f.refused("", "POST", "/api/v1/auth/oidc", `{}`, 409, "not_configured")
	f.refused(root, "POST", "/api/v1/users", `{"username":"ada","oidc":true}`, 409, "not_configured")
	f.refused(root, "PUT", "/api/v1/users/root/oidc", "", 409, "not_configured")
}
