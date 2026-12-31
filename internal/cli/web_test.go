package cli

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/oidc/oidctest"
	"github.com/joeg-ita/chark/internal/servercli"
	"github.com/joeg-ita/chark/internal/vulndb/vulntest"
	"github.com/joeg-ita/chark/internal/web/webtest"
	"github.com/joeg-ita/chark/pkg/api"
)

// The web interface in a real browser.
func TestWeb(t *testing.T) {
	b := webtest.New(t)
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
	b.Eval("document.querySelector('main td a').click()")
	b.See("CVE-2021-35042", "django 3.2.0", "exploited")
	b.Press("Components")
	b.See("pypi")
	b.Press("Cryptography")
	b.See("MD5", evil)
	b.Press("Post-quantum")
	b.See("What to do", "RSA-2048")
	ok(t, "", "-p", "web", "context", "set", "main", write(t, "context.yml", `statements:
  - {asset: MD5, paths: ["**"], purpose: checksum, reason: only against errors, expires: 2099-12-31}
  - {asset: RSA, paths: ["**"], lifetime: 15y, exposure: internet, reason: the invoices, expires: 2099-12-31}
`))
	b.Eval("location.reload()") // the page keeps the last result that it read
	b.See("late", "protects nothing", "Declared by the project", "only against errors")
	ok(t, "", "-p", "web", "context", "remove", "main")
	b.Press("Upgrades")
	b.See("django", "3.2.0", "3.2.5", "CVE-2021-35042", "blocked", "Nothing is saved.")
	b.Fill("component", "django")
	b.Fill("version", "4.2.7")
	b.Press("Simulate")
	b.See("4.2.7", "major")
	b.Fill("component", "nothing")
	b.Press("Simulate")
	b.See("no component \"nothing\"")
	b.Press("Reports")
	b.See("cyclonedx-json")
	if got := b.Eval("fetch([...document.querySelectorAll('main a')].find((a) => a.textContent === 'cyclonedx-json').href).then((r) => r.json()).then((r) => r.bomFormat)"); got != "CycloneDX" {
		t.Errorf("report: %q", got)
	}
	b.Eval("[...document.querySelectorAll('main .tabs a')].find((a) => a.textContent === 'Policies').click()")
	b.See("denied", "company (server)", "no <i>django</i>")
	b.Press("Accept…")
	b.Fill("reason", "migration in January")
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
	b.Eval("location.hash = '#/search/vulnerabilities/CVE-2021-35042'")
	b.See("django 3.2.0", "critical")
	b.Eval("location.hash = '#/search/crypto/RSA*'")
	b.See("RSA-2048", "vulnerable", "Looked in the last result of 1 targets.")
	b.Eval("location.hash = '#/trust'")
	b.See("Nothing to coordinate was found.")
	trustFiles(t)
	for _, d := range []string{"authority", "service", "client"} {
		ok(t, "", "scan", d, "-p", "web")
	}
	for i := 0; i < 200 && !strings.Contains(ok(t, "", "trust", "web"), "GROUP 1"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	b.Eval("location.hash = '#/trust/web'")
	b.See("Acme Root", "private key in more targets", "shop.acme.example", "In this order", "Trust also the new keys", "Stop trusting the old keys", "Only what concerns web")
	b.Press("Users")
	b.Press("New user")
	b.Fill("username", "ada")
	b.Eval("document.getElementsByName('login')[0].value = 'oidc'")
	b.Press("Create")
	b.See("ada")
	b.Press("Groups")
	b.Press("Give a role to a group")
	b.Fill("name", "Security, Rome")
	b.Press("Give")
	b.See("ldap:security, rome") // the directory does not tell the case
	b.Press("Audit")
	b.See("exception.create", "group.role")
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

// The images of the documentation: make screenshots.
func TestScreenshots(t *testing.T) {
	dir := os.Getenv("CHARK_SCREENSHOTS")
	if dir == "" {
		t.Skip("CHARK_SCREENSHOTS is not set")
	}
	b := webtest.New(t)
	b.Dark()
	server(t, vulntest.New(t).Config())
	if code := (&servercli.CLI{Stdout: io.Discard, Stderr: io.Discard}).Run(context.Background(), []string{"-c", "srv/s.yml", "vulndb", "update"}); code != 0 {
		t.Fatal("update failed")
	}
	ok(t, password, "login", "-u", "root")
	ok(t, password, "user", "create", "alice", "--role", "system-admin")
	ok(t, password, "login", "-u", "alice")
	ok(t, "", "project", "create", "shop", "--name", "Online shop")
	t.Setenv("CHARK_PROJECT", "shop")
	write(t, "checkout/requirements.txt", "Django==3.2.0\nrequests==2.32.3\ncryptography==43.0.1\n")
	write(t, "checkout/pom.xml", `<project><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>invoices</artifactId><version>1.4.0</version><dependencies>
<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
<dependency><groupId>org.springframework</groupId><artifactId>spring-beans</artifactId><version>5.3.17</version></dependency></dependencies></project>`)
	write(t, "checkout/package-lock.json", `{"name":"storefront","version":"2.1.0","lockfileVersion":3,"packages":{"":{"name":"storefront","version":"2.1.0"},"node_modules/lodash":{"version":"4.17.20"}}}`)
	write(t, "checkout/payments/tokens.py", "import hashlib\nfrom cryptography.hazmat.primitives.asymmetric import rsa, ec\n\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\nsigner = ec.generate_private_key(ec.SECP256R1())\netag = hashlib.md5(b'cart').hexdigest()\ndigest = hashlib.sha256(b'order').digest()\n")
	ok(t, "", "policy", "set", "--global", "company", write(t, "company.rego", "package chark\ndeny contains msg if {\n\tsome v in input.vulnerabilities\n\tv.severity == \"critical\"\n\tmsg := sprintf(\"%s is critical\", [v.id])\n}\n"))
	ok(t, "", "policy", "set", "release", write(t, "release.rego", "package chark\nwarn contains msg if {\n\tsome a in input.cryptoAssets\n\ta.name == \"MD5\"\n\tmsg := \"MD5 is used\"\n}\n"))
	ok(t, "", "exception", "add", "company", "CVE-2021-35042 is critical", "--global", "--days", "30", "--reason", "The query is never built from user input")
	ok(t, "", "scan", "checkout", "-t", "checkout")
	var scans []api.Scan
	if err := json.Unmarshal([]byte(ok(t, "", "--json", "scans", "list")), &scans); err != nil {
		t.Fatal(err)
	}

	address := os.Getenv("CHARK_SERVER") + "/ui/"
	b.Open(address)
	b.See("Log in to chark")
	b.Screenshot(filepath.Join(dir, "login.png"))
	b.Fill("username", "alice")
	b.Fill("password", password)
	b.Press("Log in")
	b.See("Online shop")
	for _, p := range []struct{ name, hash, text string }{
		{"vulnerabilities", "/vulnerabilities", "lodash"}, {"quantum", "/quantum", "What to do"}, {"policy", "/policy", "Accepted by alice"},
	} {
		b.Eval("location.hash = '#/projects/shop/scans/" + scans[0].ID + p.hash + "'")
		b.See(p.text)
		b.Screenshot(filepath.Join(dir, p.name+".png"))
	}
	b.Eval("location.hash = '#/projects/shop/exceptions'")
	b.See("The query is never built")
	b.Screenshot(filepath.Join(dir, "exceptions.png"))
}
