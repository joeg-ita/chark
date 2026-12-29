package cli

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/oidc/oidctest"
	"github.com/joeg-ita/chark/internal/servercli"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/internal/web/webtest"
)

// The web interface in a real browser. CHARK_TEST_SCREENSHOTS is a directory for its pages.
func TestWeb(t *testing.T) {
	b := webtest.New(t)
	shots := os.Getenv("CHARK_TEST_SCREENSHOTS")
	shot := func(name string) {
		if shots != "" {
			b.Screenshot(filepath.Join(shots, name+".png"))
		}
	}
	idp := oidctest.New(t)
	t.Setenv(config.OIDCSecretEnv, oidctest.ClientSecret)
	l, err := net.Listen("tcp", "127.0.0.1:0") // the provider must know the address before
	if err != nil {
		t.Fatal(err)
	}
	address := l.Addr().String()
	l.Close()
	server(t, vulntest.New(t).Config()+"listen: "+address+"\nweb: {public_url: 'http://"+address+"'}\nauth: {oidc: {issuer: '"+idp.URL+"', client_id: "+oidctest.ClientID+"}}\n")
	if code := (&servercli.CLI{Stdout: io.Discard, Stderr: io.Discard}).Run(context.Background(), []string{"-c", "srv/s.yml", "vulndb", "update"}); code != 0 {
		t.Fatal("update failed")
	}

	b.Open("http://" + address + "/")
	b.See("Log in to chark", "Log in with the identity provider")
	shot("login")
	b.Fill("username", "root")
	b.Fill("password", "wrong password")
	b.Press("Log in")
	b.See("Wrong username or password.")
	b.Fill("password", password)
	b.Press("Log in")
	b.See("You are not a member of any project")
	if c := b.Eval("document.cookie + JSON.stringify(sessionStorage) + JSON.stringify({...window.localStorage})"); c != "{}{}" {
		t.Errorf("the scripts can read %q", c)
	}

	b.Press("New project")
	b.Fill("slug", "web")
	b.Fill("name", "<b>Web</b>")
	b.Press("Create")
	b.See("<b>Web</b>", "No targets yet")

	// The policies of the server count for the project.
	b.Press("Policies")
	b.Wait("location.hash === '#/projects/web/policies' || location.hash === '#/policies'")
	b.Eval("location.hash = '#/policies'")
	b.See("Policies of the server")
	b.Press("New policy")
	b.Fill("name", "company")
	b.Fill("rego", "package chark\ndeny contains")
	b.Press("Save")
	b.See("rego_parse_error")
	b.Fill("rego", "package chark\ndeny contains \"no <i>django</i>\" if { some c in input.components; c.name == \"django\" }\n")
	b.Press("Save")
	b.See("Policy company saved")

	// The names come from who writes the artifact.
	const evil = `<img src=x onerror="document.title='pwned'">.py`
	write(t, "app/requirements.txt", "Django==3.2.0\n")
	write(t, "app/"+evil, "import hashlib\nhashlib.md5(b'x')\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "scan", "app", "-p", "web", "-t", "shop")
	b.Eval("location.hash = '#/projects/web'")
	b.See("shop", "succeeded")
	b.Eval("location.hash = '#/projects/web/scans'")
	b.See("1 critical")
	shot("scans")
	b.Eval("document.querySelector('main td a').click()")
	b.See("CVE-2021-35042", "django 3.2.0", "exploited")
	shot("vulnerabilities")
	b.Press("Components")
	b.See("pypi")
	b.Press("Cryptography")
	b.See("MD5", evil)
	shot("cryptography")
	b.Press("Post-quantum")
	b.See("What to do", "RSA-2048")
	shot("quantum")
	b.Press("Reports")
	b.See("cyclonedx-json")
	if got := b.Eval("fetch([...document.querySelectorAll('main a')].find((a) => a.textContent === 'cyclonedx-json').href).then((r) => r.json()).then((r) => r.bomFormat)"); got != "CycloneDX" {
		t.Errorf("report: %q", got)
	}
	b.Eval("[...document.querySelectorAll('main .tabs a')].find((a) => a.textContent === 'Policies').click()")
	b.See("denied", "company (server)", "no <i>django</i>")
	b.Press("Accept…")
	b.Fill("reason", "migration in January")
	shot("policy")
	b.Press("Accept")
	b.See("accepted", "Accepted by root until", "migration in January")
	b.Eval("location.hash = '#/projects/web/exceptions'")
	b.See("migration in January", "company (server)")
	b.Press("Remove")
	b.Press("Press again to confirm")
	b.See("No exceptions.")

	b.Press("Members")
	b.See("No group has a role.")
	b.Press("Add somebody or change a role")
	b.Fill("user", "root")
	b.Press("Save")
	b.See("viewer")
	b.Press("Search")
	b.Fill("name", "djan*")
	b.Press("Search")
	b.Wait("location.hash === '#/search'")
	b.Fill("name", "djan*")
	b.Eval("document.querySelector('main form button').click()")
	b.See("Looked in the last result of 1 targets.", "django 3.2.0")
	shot("search")
	b.Eval("location.hash = '#/search/vulnerabilities/CVE-2021-35042'")
	b.See("django 3.2.0", "critical")
	b.Press("Users")
	b.Press("New user")
	b.Fill("username", "ada")
	b.Eval("document.getElementsByName('login')[0].value = 'oidc'")
	b.Press("Create")
	b.See("ada")
	shot("users")
	b.Press("Groups")
	b.Press("Give a role to a group")
	b.Fill("name", "Security, Rome")
	b.Press("Give")
	b.See("ldap:security, rome") // the directory does not tell the case
	b.Press("Audit")
	b.See("exception.create", "group.role")
	shot("audit")
	b.Eval("location.hash = '#/nope/%E0'")
	b.See("There is no such page.")
	b.Eval("location.hash = '#/projects/nope'")
	b.See("No such project.")
	b.Press("Log out")
	b.See("Log in to chark")

	// With the provider the browser goes there and comes back.
	idp.Set(func(p *oidctest.Provider) { p.Deny = true })
	b.Press("Log in with the identity provider")
	b.See("not today")
	idp.Set(func(p *oidctest.Provider) { p.Deny = false })
	idp.As("1", "ada")
	b.Press("Log in with the identity provider")
	b.See("ada", "No such project.") // where the page was before the login
	b.Press("Projects")
	b.See("You are not a member of any project")
	if at := b.Eval("location.pathname + location.search"); at != "/ui/" { // without the hash
		t.Errorf("the code is still in the address: %s", at)
	}
	b.Open("http://" + address + "/ui/oidc?code=evil&state=x")
	b.See("This is not the answer to a login of this page")

	if b.Eval("document.title") == "pwned" || b.Eval("document.querySelectorAll('main img, main i, main b').length") != "0" {
		t.Error("a name became HTML")
	}
	for _, p := range b.Problems() {
		t.Errorf("in the browser: %s", p)
	}
}
