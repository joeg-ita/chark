// Package ldap asks a directory whether a password is right, who a person is and which groups
// they are in. The password is only tried on the directory: it is never kept.
package ldap

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	goldap "github.com/go-ldap/ldap/v3"
)

var (
	// ErrUnavailable: the directory does not answer, or does not let this server search.
	ErrUnavailable = errors.New("the directory is not available")
	// ErrRejected: no such person, or a wrong password. It does not say which.
	ErrRejected = errors.New("wrong username or password for the directory")
	// ErrGone: the person is no longer among those who can log in.
	ErrGone = errors.New("the person is no longer in the directory")
)

const timeout = 10 * time.Second

// DN, as the name of an attribute, stands for the whole name of an entry.
const DN = "dn"

// Placeholders of the filters, replaced with the value escaped.
const (
	Username = "{username}"
	UserDN   = "{dn}"
)

// Config describes the directory. Without a URL there is none.
type Config struct {
	URL      string // ldaps://, or ldap:// with StartTLS
	StartTLS bool
	// CA is the certificate of the authority, in PEM; empty for those of the system.
	CA []byte
	// BindDN and BindPassword are of the account that searches; empty for an anonymous search.
	BindDN, BindPassword string

	UserBase, UserFilter              string // the filter has Username
	UsernameAttribute, IDAttribute    string
	GroupBase, GroupFilter, GroupName string // the filter has UserDN or Username; no groups without a base

	// CreateUsers creates the users that do not exist, without roles of their own.
	CreateUsers bool
}

// Person is somebody in the directory.
type Person struct {
	// ID does not change with the name. It is made of printable characters.
	ID       string
	Username string
	Groups   []string // in lower case
}

// Directory is an LDAP server, contacted when it is needed.
type Directory struct {
	cfg Config
	tls *tls.Config
}

// New does not contact the directory: the server must start without it too.
func New(cfg Config) (*Directory, error) {
	d := &Directory{cfg: cfg, tls: &tls.Config{MinVersion: tls.VersionTLS12}}
	if len(cfg.CA) > 0 {
		d.tls.RootCAs = x509.NewCertPool()
		if !d.tls.RootCAs.AppendCertsFromPEM(cfg.CA) {
			return nil, errors.New("the CA of the directory has no PEM certificate")
		}
	}
	for _, f := range []string{cfg.userFilter("x"), cfg.groupFilter("cn=x", "x")} {
		if _, err := goldap.CompileFilter(f); err != nil {
			return nil, fmt.Errorf("filter %s: %w", f, err)
		}
	}
	return d, nil
}

// Config returns the configuration.
func (d *Directory) Config() Config { return d.cfg }

func (c Config) userFilter(username string) string {
	return strings.ReplaceAll(c.UserFilter, Username, goldap.EscapeFilter(username))
}

func (c Config) groupFilter(dn, username string) string {
	return strings.NewReplacer(UserDN, goldap.EscapeFilter(dn), Username, goldap.EscapeFilter(username)).Replace(c.GroupFilter)
}

// connect opens a connection as the account that searches.
func (d *Directory) connect() (*goldap.Conn, error) {
	c, err := goldap.DialURL(d.cfg.URL, goldap.DialWithDialer(&net.Dialer{Timeout: timeout}), goldap.DialWithTLSConfig(d.tls.Clone()))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	c.SetTimeout(timeout)
	if d.cfg.StartTLS {
		t := d.tls.Clone()
		t.ServerName = host(d.cfg.URL)
		err = c.StartTLS(t)
	}
	if err == nil {
		err = d.bindSearcher(c)
	}
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return c, nil
}

func (d *Directory) bindSearcher(c *goldap.Conn) error {
	if d.cfg.BindDN == "" {
		return c.UnauthenticatedBind("")
	}
	return c.Bind(d.cfg.BindDN, d.cfg.BindPassword)
}

func host(rawURL string) string {
	_, h, _ := strings.Cut(rawURL, "://")
	h, _, _ = strings.Cut(h, "/")
	if name, _, err := net.SplitHostPort(h); err == nil {
		return name
	}
	return strings.Trim(h, "[]")
}

// Login verifies a password.
func (d *Directory) Login(username, password string) (Person, error) {
	// To a directory a name without a password is an anonymous login, which succeeds.
	if username == "" || password == "" {
		return Person{}, ErrRejected
	}
	c, err := d.connect()
	if err != nil {
		return Person{}, err
	}
	defer c.Close()
	e, err := d.find(c, d.cfg.userFilter(username))
	if errors.Is(err, ErrGone) {
		return Person{}, ErrRejected
	}
	if err != nil {
		return Person{}, err
	}
	if err := c.Bind(e.DN, password); err != nil {
		if goldap.IsErrorAnyOf(err, goldap.LDAPResultInvalidCredentials, goldap.LDAPResultInappropriateAuthentication,
			goldap.LDAPResultConstraintViolation, goldap.LDAPResultUnwillingToPerform, goldap.LDAPResultInsufficientAccessRights) {
			return Person{}, ErrRejected // also a locked or expired account
		}
		return Person{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	// The person may not have the right to search.
	if err := d.bindSearcher(c); err != nil {
		return Person{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return d.person(c, e)
}

// Lookup finds again who logged in: with ErrGone they must not be let in any more. The filter
// of the users can leave out the disabled accounts.
func (d *Directory) Lookup(ids []string, each func(id string, p Person, err error) error) error {
	if len(ids) == 0 {
		return nil
	}
	c, err := d.connect()
	if err != nil {
		return err
	}
	defer c.Close()
	anybody := strings.ReplaceAll(d.cfg.UserFilter, Username, "*")
	for _, id := range ids {
		var p Person
		e, err := d.find(c, "(&"+anybody+"("+d.cfg.IDAttribute+"="+id+"))")
		if err == nil {
			p, err = d.person(c, e)
		}
		if err != nil && !errors.Is(err, ErrGone) {
			return err // the directory has a problem, not the person
		}
		if err := each(id, p, err); err != nil {
			return err
		}
	}
	return nil
}

// find returns the only entry of a person.
func (d *Directory) find(c *goldap.Conn, filter string) (*goldap.Entry, error) {
	es, err := search(c, d.cfg.UserBase, filter, d.cfg.UsernameAttribute, d.cfg.IDAttribute)
	if err != nil {
		return nil, err
	}
	switch len(es) {
	case 0:
		return nil, ErrGone
	case 1:
		return es[0], nil
	}
	return nil, fmt.Errorf("%w: %d entries correspond to one person: the user filter is too wide", ErrUnavailable, len(es))
}

func (d *Directory) person(c *goldap.Conn, e *goldap.Entry) (Person, error) {
	p := Person{ID: escape(e.GetRawAttributeValue(d.cfg.IDAttribute)), Username: e.GetAttributeValue(d.cfg.UsernameAttribute)}
	if p.ID == "" {
		return Person{}, fmt.Errorf("%w: the entry of the person has no attribute %s: set id_attribute", ErrUnavailable, d.cfg.IDAttribute)
	}
	if d.cfg.GroupBase == "" {
		return p, nil
	}
	gs, err := search(c, d.cfg.GroupBase, d.cfg.groupFilter(e.DN, p.Username), d.cfg.GroupName)
	if err != nil {
		return Person{}, err
	}
	for _, g := range gs {
		names := []string{g.DN}
		if d.cfg.GroupName != DN {
			names = g.GetAttributeValues(d.cfg.GroupName)
		}
		for _, n := range names {
			p.Groups = append(p.Groups, strings.ToLower(n))
		}
	}
	slices.Sort(p.Groups)
	p.Groups = slices.Compact(p.Groups)
	return p, nil
}

func search(c *goldap.Conn, base, filter string, attributes ...string) ([]*goldap.Entry, error) {
	r, err := c.Search(goldap.NewSearchRequest(base, goldap.ScopeWholeSubtree, goldap.NeverDerefAliases, 0, int(timeout/time.Second), false, filter, attributes, nil))
	if err != nil {
		return nil, fmt.Errorf("%w: searching %q: %w", ErrUnavailable, base, err)
	}
	return r.Entries, nil
}

// escape writes a value, that can be binary, as it is written in a filter.
func escape(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		if c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			s.WriteByte(c)
		} else {
			fmt.Fprintf(&s, `\%02x`, c)
		}
	}
	return s.String()
}
