// Package oidc asks an OpenID Connect provider who a person is. The client gets an
// authorization code with the browser; the server exchanges it here, so that neither the
// client secret nor the tokens of the provider reach the client.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/joeg-ita/chark/pkg/api"
)

var (
	// ErrUnavailable: the provider does not answer, or refuses this server.
	ErrUnavailable = errors.New("the identity provider is not available")
	// ErrRejected: the code or the identity is not valid.
	ErrRejected = errors.New("the login with the identity provider is not valid: try again")
	// ErrRequest: the request cannot come from a client of chark.
	ErrRequest = errors.New("invalid code, verifier, nonce or redirect address")
)

const (
	timeout = 10 * time.Second
	// retryAfter is how long a provider that failed is left alone: the route is public.
	retryAfter = 10 * time.Second
	maxField   = 8192
)

// Config describes the provider. Without an issuer there is none.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string // "" for a public client
	// UsernameClaim is the claim compared with the usernames at the first login.
	UsernameClaim string
	Scopes        []string // besides openid
	// GroupsClaim is the claim with the names of the groups, "" to ignore them. The dots enter
	// in the objects: realm_access.roles.
	GroupsClaim string
	// CreateUsers creates the users that do not exist, without any role.
	CreateUsers bool
	// RedirectPort is the port on which the client waits for the browser; 0 is any.
	RedirectPort int
	// WebRedirect is the page of the web interface where the browser comes back; "" if there is none.
	WebRedirect string
}

// Identity is a person, for the provider.
type Identity struct {
	Subject string
	// Username is the value of the claim; "" if it is missing or not verified.
	Username string
	// Groups are nil if the provider did not say them.
	Groups []string
}

// Provider is an OpenID Connect provider, contacted when it is needed.
type Provider struct {
	cfg    Config
	client *http.Client
	now    func() time.Time

	mu       sync.Mutex
	provider *gooidc.Provider
	basic    bool // the client secret goes in the Authorization header
	failure  error
	failedAt time.Time
}

// New does not contact the provider: the server must start without it too.
func New(cfg Config) *Provider {
	return &Provider{cfg: cfg, client: &http.Client{Timeout: timeout}, now: time.Now}
}

// Config returns the configuration.
func (p *Provider) Config() Config { return p.cfg }

// discover returns the addresses of the provider, reading them the first time.
func (p *Provider) discover(ctx context.Context) (*gooidc.Provider, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.provider != nil {
		return p.provider, nil
	}
	if p.failure != nil && p.now().Sub(p.failedAt) < retryAfter {
		return nil, p.failure
	}
	// Who gives up must not make it fail for the others.
	pr, err := gooidc.NewProvider(gooidc.ClientContext(context.WithoutCancel(ctx), p.client), p.cfg.Issuer)
	var meta struct {
		AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
	}
	if err == nil {
		err = pr.Claims(&meta)
	}
	if err != nil {
		p.failure, p.failedAt = fmt.Errorf("%w: %w", ErrUnavailable, err), p.now()
		return nil, p.failure
	}
	p.provider, p.failure = pr, nil
	p.basic = len(meta.AuthMethods) == 0 || slices.Contains(meta.AuthMethods, "client_secret_basic")
	return pr, nil
}

// AuthorizationEndpoint is where the browser goes to log in.
func (p *Provider) AuthorizationEndpoint(ctx context.Context) (string, error) {
	pr, err := p.discover(ctx)
	if err != nil {
		return "", err
	}
	return pr.Endpoint().AuthURL, nil
}

// Scopes to ask for.
func (p *Provider) Scopes() []string {
	return append([]string{gooidc.ScopeOpenID}, slices.DeleteFunc(slices.Clone(p.cfg.Scopes), func(s string) bool { return s == gooidc.ScopeOpenID })...)
}

// Exchange redeems the code that the client received.
func (p *Provider) Exchange(ctx context.Context, in api.OIDCLoginRequest) (Identity, error) {
	if !valid(in, p.cfg.WebRedirect) {
		return Identity{}, ErrRequest
	}
	pr, err := p.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	oc := oauth2.Config{ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret, Endpoint: pr.Endpoint(), RedirectURL: in.RedirectURI}
	oc.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	if p.cfg.ClientSecret != "" && p.basic {
		oc.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
	}
	ctx = gooidc.ClientContext(ctx, p.client)
	tok, err := oc.Exchange(ctx, in.Code, oauth2.VerifierOption(in.Verifier))
	if re, ok := errors.AsType[*oauth2.RetrieveError](err); ok {
		// The body is not quoted: nobody knows what is in it.
		kind := ErrUnavailable
		if re.ErrorCode == "invalid_grant" {
			kind = ErrRejected
		}
		return Identity{}, fmt.Errorf("%w: token endpoint: status %d, error %q", kind, re.Response.StatusCode, re.ErrorCode)
	}
	if err != nil {
		return Identity{}, fmt.Errorf("%w: token endpoint: %w", ErrUnavailable, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := pr.VerifierContext(ctx, &gooidc.Config{ClientID: p.cfg.ClientID, Now: p.now}).Verify(ctx, raw)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: ID token: %w", ErrRejected, err)
	}
	if id.Nonce != in.Nonce {
		return Identity{}, fmt.Errorf("%w: ID token: wrong nonce", ErrRejected)
	}
	if id.Subject == "" {
		return Identity{}, fmt.Errorf("%w: ID token: no subject", ErrRejected)
	}
	var claims map[string]any
	if err := id.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("%w: ID token: %w", ErrRejected, err)
	}
	return Identity{Subject: id.Subject, Username: username(claims, p.cfg.UsernameClaim), Groups: groups(claims, p.cfg.GroupsClaim)}, nil
}

// username trusts an email address only if the provider verified it: with some of them
// people write the address they like.
func username(claims map[string]any, name string) string {
	if v := claims["email_verified"]; name == "email" && v != true && v != "true" {
		return ""
	}
	s, _ := claims[name].(string)
	return s
}

func groups(claims map[string]any, name string) []string {
	if name == "" {
		return nil
	}
	v, ok := claims[name] // the name of a claim can be a URL, with dots
	for rest := name; !ok; {
		var key string
		var deeper bool
		key, rest, deeper = strings.Cut(rest, ".")
		if v, ok = claims[key]; !ok || !deeper {
			break
		}
		if claims, ok = v.(map[string]any); !ok {
			return nil
		}
		v, ok = nil, false
	}
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		out := []string{}
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// valid accepts only the redirect to the machine of the person (RFC 8252) or to the web interface.
func valid(in api.OIDCLoginRequest, web string) bool {
	for _, s := range []string{in.Code, in.Nonce, in.Verifier, in.RedirectURI} {
		if s == "" || len(s) > maxField {
			return false
		}
	}
	if len(in.Verifier) < 43 {
		return false
	}
	if in.RedirectURI == web {
		return true
	}
	port, ok := strings.CutPrefix(in.RedirectURI, "http://"+api.OIDCRedirectHost+":")
	if !ok {
		return false
	}
	port, ok = strings.CutSuffix(port, api.OIDCRedirectPath)
	return ok && port != "" && strings.Trim(port, "0123456789") == ""
}
