package oidc

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/oidc/oidctest"
	"github.com/joeg-ita/chark/pkg/api"
)

var ctx = context.Background()

func config(p *oidctest.Provider) Config {
	return Config{Issuer: p.URL, ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret, UsernameClaim: "preferred_username", Scopes: []string{"profile", "openid"}}
}

// request logs in, as the client and the browser do.
func request(t *testing.T, idp *oidctest.Provider) api.OIDCLoginRequest {
	t.Helper()
	in := api.OIDCLoginRequest{Verifier: strings.Repeat("v", 43), Nonce: "nonce", RedirectURI: "http://127.0.0.1:4000/callback"}
	in.Code = idp.Code(t, in)
	return in
}

func TestExchange(t *testing.T) {
	idp := oidctest.New(t)
	idp.As("42", "Ada")
	p := New(config(idp))
	if ep, err := p.AuthorizationEndpoint(ctx); err != nil || ep != idp.URL+"/authorize?tenant=t" {
		t.Errorf("authorization endpoint: %q, %v", ep, err)
	}
	if got := p.Scopes(); !reflect.DeepEqual(got, []string{"openid", "profile"}) {
		t.Errorf("scopes = %v", got)
	}
	in := request(t, idp)
	id, err := p.Exchange(ctx, in)
	if err != nil || id.Subject != "42" || id.Username != "Ada" || id.Groups != nil {
		t.Fatalf("%+v, %v", id, err)
	}
	if _, err := p.Exchange(ctx, in); !errors.Is(err, ErrRejected) {
		t.Errorf("code used twice: %v", err)
	}
	if n := idp.Discoveries(); n != 1 {
		t.Errorf("%d discoveries", n)
	}
}

func TestClientAuthentication(t *testing.T) {
	for name, set := range map[string]func(*oidctest.Provider){
		"secret in the body": func(p *oidctest.Provider) { p.PostSecret = true },
		"public client":      func(p *oidctest.Provider) { p.Public = true },
	} {
		idp := oidctest.New(t)
		idp.Set(set)
		c := config(idp)
		if idp.Public {
			c.ClientSecret = ""
		}
		if _, err := New(c).Exchange(ctx, request(t, idp)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	idp := oidctest.New(t)
	c := config(idp)
	c.ClientSecret = "wrong-secret"
	_, err := New(c).Exchange(ctx, request(t, idp))
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "invalid_client") || strings.Contains(err.Error(), "wrong-secret") {
		t.Errorf("wrong secret: %v", err)
	}
}

func TestRejected(t *testing.T) {
	idp := oidctest.New(t)
	p := New(config(idp))
	for name, claims := range map[string]map[string]any{
		"other audience": {"aud": "other"},
		"other issuer":   {"iss": "https://evil.example"},
		"expired":        {"exp": time.Now().Add(-time.Minute).Unix()},
		"other nonce":    {"nonce": "x"},
		"no nonce":       {"nonce": nil},
		"no subject":     {"sub": ""},
	} {
		idp.Set(func(p *oidctest.Provider) { p.Claims = claims })
		if id, err := p.Exchange(ctx, request(t, idp)); !errors.Is(err, ErrRejected) || id.Subject != "" {
			t.Errorf("%s: %+v, %v", name, id, err)
		}
	}
	idp.Set(func(p *oidctest.Provider) { p.Claims = nil })
	in := request(t, idp)
	in.Verifier = strings.Repeat("w", 43)
	if _, err := p.Exchange(ctx, in); !errors.Is(err, ErrRejected) {
		t.Errorf("other verifier: %v", err)
	}
	idp.Set(func(p *oidctest.Provider) { p.ForeignKey = true })
	if _, err := p.Exchange(ctx, request(t, idp)); !errors.Is(err, ErrRejected) {
		t.Errorf("other key: %v", err)
	}
}

func TestInvalidRequests(t *testing.T) {
	good := api.OIDCLoginRequest{Code: "c", Verifier: strings.Repeat("v", 43), Nonce: "n", RedirectURI: "http://127.0.0.1:1/callback"}
	if !valid(good, "") {
		t.Fatal("good request refused")
	}
	web := good
	web.RedirectURI = "https://chark.example/ui/oidc"
	if !valid(web, "https://chark.example/ui/oidc") || valid(web, "") || valid(web, "https://chark.example/ui/oidc2") {
		t.Error("the redirect to the web interface")
	}
	p := New(Config{Issuer: "http://127.0.0.1:1"})
	for name, change := range map[string]func(*api.OIDCLoginRequest){
		"no code":        func(r *api.OIDCLoginRequest) { r.Code = "" },
		"long code":      func(r *api.OIDCLoginRequest) { r.Code = strings.Repeat("c", maxField+1) },
		"no nonce":       func(r *api.OIDCLoginRequest) { r.Nonce = "" },
		"short verifier": func(r *api.OIDCLoginRequest) { r.Verifier = "v" },
		"other host":     func(r *api.OIDCLoginRequest) { r.RedirectURI = "http://evil.example:1/callback" },
		"user info":      func(r *api.OIDCLoginRequest) { r.RedirectURI = "http://127.0.0.1:1@evil.example/callback" },
		"other path":     func(r *api.OIDCLoginRequest) { r.RedirectURI = "http://127.0.0.1:1/x" },
		"no port":        func(r *api.OIDCLoginRequest) { r.RedirectURI = "http://127.0.0.1:/callback" },
	} {
		r := good
		change(&r)
		if _, err := p.Exchange(ctx, r); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A provider that does not answer is left alone for a while, then asked again.
func TestUnavailable(t *testing.T) {
	idp := oidctest.New(t)
	in := request(t, idp)
	idp.Set(func(p *oidctest.Provider) { p.Down = true })
	p := New(config(idp))
	clock := time.Now()
	p.now = func() time.Time { return clock }
	if _, err := p.Exchange(ctx, in); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("down: %v", err)
	}
	idp.Set(func(p *oidctest.Provider) { p.Down = false })
	if _, err := p.AuthorizationEndpoint(ctx); !errors.Is(err, ErrUnavailable) || idp.Discoveries() != 0 {
		t.Errorf("asked again at once: %v", err)
	}
	clock = clock.Add(retryAfter)
	gone, cancel := context.WithCancel(ctx)
	cancel() // who gives up does not make it fail for the others
	if _, err := p.AuthorizationEndpoint(gone); err != nil {
		t.Errorf("up again: %v", err)
	}
	idp.Set(func(p *oidctest.Provider) { p.Down = true })
	if _, err := p.Exchange(ctx, in); !errors.Is(err, ErrUnavailable) {
		t.Errorf("token endpoint down: %v", err)
	}
	idp.Close()
	if _, err := p.Exchange(ctx, in); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no connection: %v", err)
	}
}

func TestUsername(t *testing.T) {
	for _, c := range []struct {
		claims map[string]any
		name   string
		want   string
	}{
		{map[string]any{"preferred_username": "ada"}, "preferred_username", "ada"},
		{map[string]any{"preferred_username": 1}, "preferred_username", ""},
		{map[string]any{}, "preferred_username", ""},
		{map[string]any{"email": "a@b.c", "email_verified": true}, "email", "a@b.c"},
		{map[string]any{"email": "a@b.c", "email_verified": "true"}, "email", "a@b.c"},
		{map[string]any{"email": "a@b.c", "email_verified": false}, "email", ""},
		{map[string]any{"email": "a@b.c"}, "email", ""},
	} {
		if got := username(c.claims, c.name); got != c.want {
			t.Errorf("%v: %q", c.claims, got)
		}
	}
}

func TestGroups(t *testing.T) {
	claims := map[string]any{"groups": []any{"dev", 3, "ops"}, "one": "dev", "https://a.example/roles": []any{"x"},
		"realm_access": map[string]any{"roles": []any{"admin"}, "empty": []any{}}, "number": 1.0}
	for name, want := range map[string][]string{"groups": {"dev", "ops"}, "one": {"dev"}, "https://a.example/roles": {"x"}, "realm_access.roles": {"admin"}, "realm_access.empty": {},
		"": nil, "nope": nil, "nope.x": nil, "realm_access": nil, "realm_access.nope": nil, "one.x": nil, "number": nil} {
		if got := groups(claims, name); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %#v, want %#v", name, got, want)
		}
	}
	idp := oidctest.New(t)
	c := config(idp)
	c.GroupsClaim = "groups"
	idp.Set(func(p *oidctest.Provider) { p.Claims = map[string]any{"groups": []string{"dev"}} })
	if id, err := New(c).Exchange(ctx, request(t, idp)); err != nil || len(id.Groups) != 1 || id.Groups[0] != "dev" {
		t.Errorf("%+v, %v", id, err)
	}
}
