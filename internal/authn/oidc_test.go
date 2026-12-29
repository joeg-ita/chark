package authn

import (
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/internal/oidc"
	"github.com/joeg-ita/chark/internal/oidc/oidctest"
	"github.com/joeg-ita/chark/internal/store"
	"github.com/joeg-ita/chark/pkg/api"
)

func newOIDC(c oidc.Config) *oidc.Provider { return oidc.New(c) }

func setupOIDC(t *testing.T, create bool) (*fixture, *oidctest.Provider) {
	f, idp := setup(t), oidctest.New(t)
	f.oidc = oidc.New(oidc.Config{Issuer: idp.URL, ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret, UsernameClaim: "preferred_username", CreateUsers: create})
	return f, idp
}

// oidcLogin logs in as whoever the provider says.
func (f *fixture) oidcLogin(idp *oidctest.Provider) (token, username string, err error) {
	f.t.Helper()
	in := api.OIDCLoginRequest{Verifier: strings.Repeat("v", 43), Nonce: "n", RedirectURI: "http://127.0.0.1:1/callback"}
	in.Code = idp.Code(f.t, in)
	token, username, _, err = f.LoginOIDC(ctx, in, addr)
	return token, username, err
}

func (f *fixture) lastEvent() store.AuditEvent {
	f.t.Helper()
	es, err := f.store.ListAudit(ctx, "", 0, 1)
	if err != nil || len(es) != 1 {
		f.t.Fatal(es, err)
	}
	return es[0]
}

func TestLoginOIDC(t *testing.T) {
	f, idp := setupOIDC(t, false)
	ada, err := f.store.CreateUser(ctx, store.User{Username: "ada", Login: store.LoginOIDC, GlobalRole: authz.Auditor, CreatedAt: f.clock})
	if err != nil {
		t.Fatal(err)
	}
	f.user("root", authz.SystemAdmin)

	idp.As("1", " ADA ")
	token, name, err := f.oidcLogin(idp)
	if err != nil || name != "ada" {
		t.Fatalf("%q, %v", name, err)
	}
	if p := f.accepted(token); p.ID != ada.ID || p.Global != authz.Auditor || p.Kind != authz.KindUser {
		t.Errorf("principal = %+v", p)
	}
	if e := f.lastEvent(); e.Action != ActionLogin || e.ActorName != "ada" || e.Outcome != store.OutcomeSuccess || e.RemoteAddr != addr {
		t.Errorf("audit: %+v", e)
	}
	idp.As("1", "somebody") // renamed there
	if _, name, err := f.oidcLogin(idp); err != nil || name != "ada" {
		t.Errorf("renamed: %q, %v", name, err)
	}

	for _, c := range []struct{ subject, username, msg string }{
		{"9", "root", `"root"`}, // the name of an administrator with a password
		{"9", "ada", `"ada"`},
		{"9", "eve", `"eve"`},
		{"9", `CORP\eve`, "no usable username"},
		{"9", "", "no usable username"},
	} {
		idp.As(c.subject, c.username)
		token, _, err := f.oidcLogin(idp)
		if _, ok := errors.AsType[*NoUserError](err); !ok || !strings.Contains(err.Error(), c.msg) || token != "" {
			t.Errorf("%+v: %v", c, err)
		}
		if e := f.lastEvent(); e.Outcome != store.OutcomeFailure || e.Action != ActionLogin {
			t.Errorf("%+v: audit %+v", c, e)
		}
		if err := f.store.LoginSucceeded(ctx, "", "addr:"+addr); err != nil { // these are not about the limit
			t.Fatal(err)
		}
	}

	// Without a password here, none is good, not even the empty one.
	for _, pw := range []string{"", password} {
		if _, _, _, err := f.Login(ctx, "ada", pw, "192.0.2.9"); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("password %q: %v", pw, err)
		}
	}
	if err := f.ChangePassword(ctx, f.accepted(token), "", "another long password", addr); !errors.Is(err, ErrNoPassword) {
		t.Errorf("change of password: %v", err)
	}

	yes := true
	if _, err := f.store.UpdateUser(ctx, ada.ID, store.UserUpdate{Disabled: &yes}, f.clock); err != nil {
		t.Fatal(err)
	}
	f.rejected(token, "disabled")
	idp.As("1", "ada")
	if _, _, err := f.oidcLogin(idp); err == nil {
		t.Error("disabled user logged in")
	}
}

func TestLoginOIDCCreatesUsers(t *testing.T) {
	f, idp := setupOIDC(t, true)
	f.user("root", authz.SystemAdmin)
	idp.As("1", "ada@example.org")
	token, name, err := f.oidcLogin(idp)
	if err != nil || name != "ada@example.org" {
		t.Fatalf("%q, %v", name, err)
	}
	if p := f.accepted(token); p.Global != "" || len(p.Projects) != 0 {
		t.Errorf("a new user has roles: %+v", p)
	}
	es, err := f.store.ListAudit(ctx, "", 0, 2)
	if err != nil || es[1].Action != "user.create" || es[1].Details["login"] != "oidc" {
		t.Errorf("audit: %+v, %v", es, err)
	}
	idp.As("2", "root")
	if _, _, err := f.oidcLogin(idp); err == nil {
		t.Error("the provider gave the administrator's account")
	}
}

func TestLoginOIDCFailures(t *testing.T) {
	f, idp := setupOIDC(t, true)
	idp.As("1", "ada")
	bad := api.OIDCLoginRequest{Code: "x", Verifier: strings.Repeat("v", 43), Nonce: "n", RedirectURI: "http://127.0.0.1:1/callback"}
	if _, _, _, err := f.LoginOIDC(ctx, api.OIDCLoginRequest{}, addr); !errors.Is(err, oidc.ErrRequest) {
		t.Errorf("empty: %v", err)
	}
	for range f.cfg.AddrAttempts - 1 {
		if _, _, _, err := f.LoginOIDC(ctx, bad, addr); !errors.Is(err, oidc.ErrRejected) {
			t.Fatalf("invented code: %v", err)
		}
	}
	if _, _, err := f.oidcLogin(idp); !errors.Is(err, ErrTooManyAttempts) {
		t.Errorf("over the limit: %v", err)
	}
	if e := f.lastEvent(); e.Outcome != store.OutcomeDenied {
		t.Errorf("audit: %+v", e)
	}
	f.clock = f.clock.Add(f.cfg.LoginWindow + time.Second)
	if _, _, err := f.oidcLogin(idp); err != nil {
		t.Errorf("after the window: %v", err)
	}
	if strings.Contains(f.log.String(), oidctest.ClientSecret) {
		t.Error("the secret is in the log")
	}
}

func TestNoOIDC(t *testing.T) {
	f := setup(t)
	if _, err := f.OIDC(ctx); !errors.Is(err, ErrNoOIDC) || f.HasOIDC() {
		t.Error(err)
	}
	if _, _, _, err := f.LoginOIDC(ctx, api.OIDCLoginRequest{}, addr); !errors.Is(err, ErrNoOIDC) {
		t.Error(err)
	}
	cfg := DefaultConfig()
	cfg.Password = cheap
	cfg.OIDC = oidc.Config{Issuer: "http://127.0.0.1:1", ClientID: "c", RedirectPort: 7}
	s, err := New(f.store, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || !s.HasOIDC() {
		t.Fatal(err)
	}
	if _, err := s.OIDC(ctx); !errors.Is(err, oidc.ErrUnavailable) {
		t.Error(err)
	}
	idp := oidctest.New(t)
	cfg.OIDC.Issuer = idp.URL
	if s, err = New(f.store, cfg, s.logger); err != nil {
		t.Fatal(err)
	}
	if got, err := s.OIDC(ctx); err != nil || got.ClientID != "c" || got.RedirectPort != 7 || got.AuthorizationEndpoint == "" || len(got.Scopes) != 1 {
		t.Errorf("%+v, %v", got, err)
	}
}
