// Package oidctest is an OpenID Connect provider for the tests. It lets in whoever Claims
// says, without asking anything.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/joeg-ita/chark/pkg/api"
)

// ClientID and ClientSecret are those of the only client.
const (
	ClientID     = "chark"
	ClientSecret = "s3cret/with+signs"
)

// Provider is the server. Its fields can be changed between the requests, with Set.
type Provider struct {
	*httptest.Server
	mu sync.Mutex
	// Claims are added to the ID tokens, or replace the usual ones.
	Claims map[string]any
	// Down makes every answer an error.
	Down bool
	// Public accepts the client without a secret; PostSecret only wants it in the body.
	Public, PostSecret bool
	// ForeignKey signs with a key that is not published.
	ForeignKey bool
	// Deny refuses the login.
	Deny bool

	discoveries int
	codes       map[string]url.Values
	key, other  *rsa.PrivateKey
}

// New starts a provider that ends with the test.
func New(t testing.TB) *Provider {
	t.Helper()
	p := &Provider{Claims: map[string]any{}, codes: map[string]url.Values{}}
	for _, k := range []**rsa.PrivateKey{&p.key, &p.other} {
		var err error
		if *k, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.Down {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

// Set changes the provider.
func (p *Provider) Set(fn func(*Provider)) { p.mu.Lock(); defer p.mu.Unlock(); fn(p) }

// As makes the next logins those of a person.
func (p *Provider) As(subject, username string) {
	p.Set(func(p *Provider) { p.Claims = map[string]any{"sub": subject, "preferred_username": username} })
}

// Code logs in as the client and the browser do, and returns the code.
func (p *Provider) Code(t testing.TB, in api.OIDCLoginRequest) string {
	t.Helper()
	sum := sha256.Sum256([]byte(in.Verifier))
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(p.URL + "/authorize?" + url.Values{"tenant": {"t"}, "client_id": {ClientID}, "response_type": {"code"}, "nonce": {in.Nonce}, "state": {"s"},
		"redirect_uri": {in.RedirectURI}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatal(resp.Status, err)
	}
	return loc.Query().Get("code")
}

// Discoveries is how many times the configuration was read.
func (p *Provider) Discoveries() int { p.mu.Lock(); defer p.mu.Unlock(); return p.discoveries }

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	p.discoveries++
	method := "client_secret_basic"
	if p.PostSecret {
		method = "client_secret_post"
	}
	reply(w, 200, map[string]any{"issuer": p.URL, "authorization_endpoint": p.URL + "/authorize?tenant=t", "token_endpoint": p.URL + "/token",
		"jwks_uri": p.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"}, "token_endpoint_auth_methods_supported": []string{method}})
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("tenant") != "t" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	back := url.Values{"state": {q.Get("state")}}
	if p.Deny {
		back.Set("error", "access_denied")
		back.Set("error_description", "not today")
	} else {
		code := rand.Text()
		p.codes[code] = q
		back.Set("code", code)
	}
	http.Redirect(w, r, q.Get("redirect_uri")+"?"+back.Encode(), http.StatusFound)
}

func (p *Provider) authenticated(r *http.Request) bool {
	id, secret, basic := r.BasicAuth()
	switch {
	case p.Public:
		return !basic && r.PostFormValue("client_id") == ClientID
	case p.PostSecret:
		return !basic && r.PostFormValue("client_secret") == ClientSecret
	}
	secret, _ = url.QueryUnescape(secret)
	return basic && id == ClientID && secret == ClientSecret
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if !p.authenticated(r) {
		reply(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	q, ok := p.codes[r.PostFormValue("code")]
	delete(p.codes, r.PostFormValue("code"))
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != q.Get("code_challenge") || r.PostFormValue("redirect_uri") != q.Get("redirect_uri") {
		reply(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	now := time.Now()
	claims := map[string]any{"iss": p.URL, "aud": ClientID, "sub": "1", "nonce": q.Get("nonce"), "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	maps.Copy(claims, p.Claims)
	key := p.key
	if p.ForeignKey {
		key = p.other
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, nil)
	if err != nil {
		panic(err)
	}
	b, _ := json.Marshal(claims)
	jws, err := s.Sign(b)
	if err != nil {
		panic(err)
	}
	raw, _ := jws.CompactSerialize()
	reply(w, 200, map[string]any{"access_token": "access", "token_type": "Bearer", "id_token": raw})
}
