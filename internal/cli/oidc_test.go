package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/oidc/oidctest"
	"github.com/joeg-ita/chark/pkg/api"
)

// visit is a browser that follows the redirects to the end.
func visit(page string) (string, error) {
	resp, err := http.Get(page)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func loginWith(ctx context.Context, stdin io.Reader, stderr io.Writer, browser func(string) error, args ...string) (int, string) {
	var out bytes.Buffer
	code := (&CLI{Stdin: stdin, Stdout: &out, Stderr: stderr, Browser: browser}).Run(ctx, append([]string{"login"}, args...))
	return code, out.String()
}

func TestLoginOIDC(t *testing.T) {
	idp := oidctest.New(t)
	t.Setenv(config.OIDCSecretEnv, oidctest.ClientSecret)
	server(t, "auth: {oidc: {issuer: '"+idp.URL+"', client_id: "+oidctest.ClientID+"}}\n")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "user", "create", "ada", "--oidc")
	ok(t, password, "user", "create", "bob")
	if out := ok(t, "", "user", "list"); strings.Count(out, "oidc") != 1 || strings.Count(out, "password") != 2 {
		t.Errorf("users:\n%s", out)
	}

	idp.As("1", "ada")
	var page, last string
	browser := func(p string) (err error) {
		page = p
		// Somebody else calls first: it is not the answer, and the login goes on.
		u, _ := url.Parse(p)
		back := u.Query().Get("redirect_uri")
		if resp, err := http.Get(back + "?code=evil&state=x"); err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("a wrong state: %v, %v", resp, err)
		}
		last, err = visit(p)
		return err
	}
	var errs buffer
	code, out := loginWith(t.Context(), strings.NewReader(""), &errs, browser)
	if code != ExitOK || !strings.Contains(out, "ada logged in on") || !strings.Contains(errs.String(), page) || !strings.Contains(last, "go back to the terminal") {
		t.Fatalf("exit %d, %q, %q, page %q", code, out, errs.String(), last)
	}
	if out := ok(t, "", "whoami"); !strings.Contains(out, "ada") {
		t.Errorf("whoami: %s", out)
	}
	if code, _, errs := runWith(t.Context(), password+"\nanother long password\n", "password"); code != ExitError || !strings.Contains(errs, "identity provider") {
		t.Errorf("password: %d, %q", code, errs)
	}

	// The browser is on another machine.
	r, w := io.Pipe()
	defer w.Close()
	errs = buffer{}
	done := make(chan string, 1)
	go func() {
		code, out := loginWith(t.Context(), r, &errs, nil, "--no-browser")
		done <- fmt.Sprint(code, out)
	}()
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(errs.String(), "paste"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(errs.String())
		}
	}
	for _, l := range strings.Split(errs.String(), "\n") {
		if strings.HasPrefix(l, "http") {
			page = l
		}
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(page)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	fmt.Fprintf(w, "nonsense\n\n%s\n", resp.Header.Get("Location"))
	if got := <-done; !strings.HasPrefix(got, "0ada logged in") || !strings.Contains(errs.String(), "not the address") {
		t.Errorf("pasted: %s, %s", got, errs.String())
	}

	// Who is not let in keeps the session of before.
	open := func(p string) error { _, err := visit(p); return err }
	fails := func(msg string) {
		t.Helper()
		var errs buffer
		if code, out := loginWith(t.Context(), strings.NewReader(""), &errs, open); code != ExitError || out != "" || !strings.Contains(errs.String(), msg) {
			t.Errorf("exit %d, %q, %q; want %q", code, out, errs.String(), msg)
		}
	}
	idp.As("2", "bob")
	fails(`no enabled user of the server corresponds to "bob"`)
	idp.Set(func(p *oidctest.Provider) { p.Deny = true })
	fails("refused the login: access_denied not today")
	idp.Set(func(p *oidctest.Provider) { p.Deny = false })
	ok(t, "", "whoami")

	ok(t, password, "login", "-u", "root")
	ok(t, "", "user", "set-oidc", "bob")
	if code, _ := loginWith(t.Context(), strings.NewReader(""), io.Discard, open); code != ExitOK {
		t.Error("bob cannot log in after set-oidc")
	}

	ctx, cancel := context.WithCancel(t.Context())
	if code, _ := loginWith(ctx, strings.NewReader(""), io.Discard, func(string) error { cancel(); return errors.New("no browser") }); code == ExitOK {
		t.Error("interrupted login succeeded")
	}
}

func TestLoginOIDCRefusals(t *testing.T) {
	server(t, "")
	refused(t, "no identity provider: use --username", "login")
	refused(t, "without --username", "login", "-u", "root", "--no-browser")
	t.Setenv("CHARK_SERVER", "")
	write(t, "chark.yml", "server: https://evil.example\n")
	refused(t, "not sent to a server named only by ./chark.yml", "login")
}

func TestAuthorizationURL(t *testing.T) {
	in := api.OIDCLoginRequest{Verifier: "v", Nonce: "n", RedirectURI: "http://127.0.0.1:1/callback"}
	got, err := authorizationURL(api.OIDC{AuthorizationEndpoint: "https://id.example/a?tenant=t&state=x#f", ClientID: "c&d", Scopes: []string{"openid", "email"}}, in, "s")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(got)
	q := u.Query()
	if u.Host != "id.example" || u.Fragment != "" || q.Get("tenant") != "t" || q["state"][0] != "s" || len(q["state"]) != 1 || q.Get("client_id") != "c&d" || q.Get("scope") != "openid email" {
		t.Error(got)
	}
	for _, bad := range []string{"", "file:///etc/passwd", "javascript:alert(1)", "http://id.example/a", "https://u:p@id.example/a", "--help", "://"} {
		if got, err := authorizationURL(api.OIDC{AuthorizationEndpoint: bad}, in, "s"); err == nil {
			t.Errorf("%q accepted: %s", bad, got)
		}
	}
}

func TestBrowserCommand(t *testing.T) {
	for goos, want := range map[string]string{"linux": "xdg-open", "freebsd": "xdg-open", "darwin": "open", "windows": "rundll32"} {
		if got, _ := browserCommand(goos); got != want {
			t.Errorf("%s: %s", goos, got)
		}
	}
	t.Setenv("PATH", t.TempDir())
	if err := openBrowser("https://id.example"); err == nil {
		t.Error("no browser, no error")
	}
}
