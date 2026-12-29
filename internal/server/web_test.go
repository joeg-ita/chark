package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/authz"
	"github.com/joeg-ita/chark/pkg/api"
)

func TestWebSession(t *testing.T) {
	f := setup(t)
	f.user("root", authz.SystemAdmin)
	request := func(method, path, body string, header map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for k, v := range header {
			r.Header.Set(k, v)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		f.srv.ServeHTTP(w, r)
		return w
	}
	login := `{"username":"root","password":"` + password + `","cookie":true}`
	w := request("POST", "/api/v1/auth/login", login, nil)
	cookies := w.Result().Cookies()
	if w.Code != 200 || strings.Contains(w.Body.String(), "token") || len(cookies) != 1 {
		t.Fatalf("%d %s %v", w.Code, w.Body, cookies)
	}
	c := cookies[0]
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || !strings.HasPrefix(c.Name, "__Host-") || c.Expires.IsZero() || strings.Contains(w.Body.String(), c.Value) {
		t.Errorf("%+v", c)
	}
	if strings.Contains(f.log.String(), c.Value) {
		t.Error("the token is in the log")
	}
	if w := call[api.LoginResponse](f, "", "POST", "/api/v1/auth/login", strings.Replace(login, "true", "false", 1), 200); w.Token == "" {
		t.Error("no token without the cookie")
	}

	const project = `{"slug":"web","name":"Web"}`
	for _, x := range []struct {
		name, method, path string
		header             map[string]string
		code               int
	}{
		{"its page", "POST", "/api/v1/projects", map[string]string{"Sec-Fetch-Site": "same-origin"}, 201},
		{"another site", "POST", "/api/v1/projects", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"another host of the same site", "POST", "/api/v1/projects", map[string]string{"Sec-Fetch-Site": "same-site"}, 403},
		{"another site, an old browser", "POST", "/api/v1/projects", map[string]string{"Origin": "https://evil.example"}, 403},
		{"reading", "GET", "/api/v1/projects", nil, 200},
		{"a wrong token wins over the cookie", "GET", "/api/v1/projects", map[string]string{"Authorization": "Bearer nope"}, 401},
		{"another scheme", "GET", "/api/v1/projects", map[string]string{"Authorization": "Basic cm9vdDp4"}, 401},
	} {
		if w := request(x.method, x.path, project, x.header, c); w.Code != x.code {
			t.Errorf("%s: %d %s", x.name, w.Code, w.Body)
		}
	}

	w = request("POST", "/api/v1/auth/logout", "", map[string]string{"Sec-Fetch-Site": "same-origin"}, c)
	if got := w.Result().Cookies(); w.Code != 204 || len(got) != 1 || got[0].MaxAge >= 0 || got[0].Value != "" {
		t.Errorf("logout: %d %v", w.Code, got)
	}
	if w := request("GET", "/api/v1/me", "", nil, c); w.Code != 401 {
		t.Errorf("after the logout: %d", w.Code)
	}
}

func TestWebPages(t *testing.T) {
	f := setup(t)
	if w := send(f.srv, "", "GET", "/ui/", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "<!doctype html>") || w.Header().Get("Content-Security-Policy") == "" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	if w := send(f.srv, "", "GET", "/", ""); w.Code != 303 || w.Header().Get("Location") != "/ui/" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	f.refused("", "GET", "/other", "", 404, "not_found")
	o := f.srv.Options
	o.Web = false
	off, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/", "/ui/", "/ui/app.js"} {
		if w := send(off, "", "GET", p, ""); w.Code != 404 {
			t.Errorf("turned off, %s: %d", p, w.Code)
		}
	}
}
