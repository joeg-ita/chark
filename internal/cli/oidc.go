package cli

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/joeg-ita/chark/internal/client"
	"github.com/joeg-ita/chark/pkg/api"
)

// oidcTimeout is how long a person has to log in.
const oidcTimeout = 5 * time.Minute

// loginOIDC gets a code from the identity provider with the browser (RFC 8252: a redirect to
// this machine, and PKCE) and gives it to the server, which redeems it.
func (c *CLI) loginOIDC(server string, noBrowser bool) error {
	cl, err := client.New(server, "")
	if err != nil {
		return err
	}
	var info api.OIDC
	if err := cl.Do(c.ctx, "GET", client.Path("auth", "oidc"), nil, &info); err != nil {
		if client.HasCode(err, api.CodeNotConfigured) {
			return errors.New("the server has no identity provider: use --username")
		}
		return err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(api.OIDCRedirectHost, strconv.Itoa(info.RedirectPort)))
	if err != nil {
		return fmt.Errorf("waiting for the browser: %w", err)
	}
	defer ln.Close()
	state := rand.Text()
	in := api.OIDCLoginRequest{Verifier: rand.Text() + rand.Text(), Nonce: rand.Text(), RedirectURI: "http://" + ln.Addr().String() + api.OIDCRedirectPath}
	page, err := authorizationURL(info, in, state)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(c.ctx, oidcTimeout)
	defer cancel()
	answers := make(chan url.Values, 1)
	srv := &http.Server{Handler: callback(state, answers), ReadTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }() // ends with Shutdown
	defer func() {                    // the browser must receive the page
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	fmt.Fprintf(c.Stderr, "Log in on this page to open a session on %s:\n\n%s\n\n", server, page)
	if noBrowser {
		fmt.Fprintln(c.Stderr, "If the browser is on another machine it ends on a page that does not open: paste its address here.")
		go c.pasted(state, answers)
	} else {
		open := c.Browser
		if open == nil {
			open = openBrowser
		}
		if err := open(page); err != nil {
			c.logger.Warn("the browser did not open: use the address above, or --no-browser", "error", err)
		}
	}
	var q url.Values
	select {
	case q = <-answers:
	case <-ctx.Done():
		if c.ctx.Err() != nil {
			return c.ctx.Err()
		}
		return errors.New("nobody logged in: try again")
	}
	if e := q.Get("error"); e != "" {
		return fmt.Errorf("the identity provider refused the login: %s", printable(strings.TrimSpace(e+" "+q.Get("error_description"))))
	}
	in.Code = q.Get("code")
	var out api.LoginResponse
	if err := cl.Do(c.ctx, "POST", client.Path("auth", "oidc"), in, &out); err != nil {
		return err
	}
	return c.loggedIn(server, out.Username, out)
}

// authorizationURL is the page to open. The address comes from the server: it must be a web
// page, and not something else that the machine would open.
func authorizationURL(info api.OIDC, in api.OIDCLoginRequest, state string) (string, error) {
	u, err := url.Parse(info.AuthorizationEndpoint)
	if err != nil || u.User != nil {
		return "", errors.New("the server gave an invalid address of the identity provider")
	}
	if _, err := client.Server(u.Scheme + "://" + u.Host); err != nil {
		return "", errors.New("the server gave an address of the identity provider that is not https")
	}
	sum := sha256.Sum256([]byte(in.Verifier))
	q := u.Query()
	for k, v := range map[string]string{"response_type": "code", "client_id": info.ClientID, "scope": strings.Join(info.Scopes, " "), "redirect_uri": in.RedirectURI,
		"state": state, "nonce": in.Nonce, "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "code_challenge_method": "S256"} {
		q.Set(k, v)
	}
	u.RawQuery, u.Fragment = q.Encode(), ""
	return u.String(), nil
}

// answer accepts the parameters of the redirect only if they are for this login.
func answer(q url.Values, state string, answers chan<- url.Values) bool {
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 || q.Get("code") == "" && q.Get("error") == "" {
		return false
	}
	select {
	case answers <- q:
	default: // the page was reloaded
	}
	return true
}

func callback(state string, answers chan<- url.Values) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+api.OIDCRedirectPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Connection", "close")
		text := "chark has the answer: go back to the terminal. You can close this page."
		if !answer(r.URL.Query(), state, answers) {
			w.WriteHeader(http.StatusBadRequest)
			text = "This is not the answer to the login in progress."
		}
		fmt.Fprintf(w, "<!doctype html><title>chark</title><p>%s</p>\n", text)
	})
	return mux
}

// pasted reads from stdin the address where the browser ended.
func (c *CLI) pasted(state string, answers chan<- url.Values) {
	for sc := bufio.NewScanner(c.Stdin); sc.Scan(); {
		line := strings.TrimSpace(sc.Text())
		if u, err := url.Parse(line); err == nil && answer(u.Query(), state, answers) {
			return
		}
		if line != "" {
			fmt.Fprintln(c.Stderr, "This is not the address where the login in progress ends: try again.")
		}
	}
}

func openBrowser(page string) error {
	name, args := browserCommand(runtime.GOOS)
	cmd := exec.Command(name, append(args, page)...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func browserCommand(goos string) (string, []string) {
	switch goos {
	case "darwin":
		return "open", nil
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler"}
	}
	return "xdg-open", nil
}
