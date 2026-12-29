// Package ldaptest is a small LDAP directory for the tests. It knows the simple bind, the search
// with the filters that chark uses, and StartTLS.
package ldaptest

import (
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
)

// The account that searches.
const (
	BindDN       = "cn=chark,dc=example,dc=org"
	BindPassword = "s3arch,er"
	PeopleBase   = "ou=people,dc=example,dc=org"
	GroupsBase   = "ou=groups,dc=example,dc=org"
)

// Entry is an entry of the directory.
type Entry struct {
	Password string
	Attrs    map[string][]string
}

// Directory is the server.
type Directory struct {
	Addr string
	// CA is the certificate of the server, in PEM.
	CA []byte

	mu      sync.Mutex
	entries map[string]Entry
	down    bool
	binds   []string
	tls     *tls.Config
}

// New starts a directory in plain LDAP with StartTLS, that ends with the test.
func New(t testing.TB) *Directory { return start(t, false) }

// NewTLS starts one that speaks ldaps.
func NewTLS(t testing.TB) *Directory { return start(t, true) }

func start(t testing.TB, ldaps bool) *Directory {
	t.Helper()
	// Only its certificate is needed.
	h := httptest.NewTLSServer(nil)
	h.Close()
	d := &Directory{entries: map[string]Entry{BindDN: {Password: BindPassword}},
		CA:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw}),
		tls: &tls.Config{Certificates: h.TLS.Certificates}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.Addr = ln.Addr().String()
	if ldaps {
		ln = tls.NewListener(ln, d.tls)
	}
	var wg sync.WaitGroup
	conns := map[net.Conn]bool{}
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			conns[c] = true
			d.mu.Unlock()
			wg.Go(func() { defer c.Close(); d.serve(c) })
		}
	})
	t.Cleanup(func() {
		ln.Close()
		d.mu.Lock()
		for c := range conns {
			c.Close()
		}
		d.mu.Unlock()
		wg.Wait()
	})
	return d
}

// Person adds or replaces somebody, with the groups, that are created if they are missing.
func (d *Directory) Person(uid, id, password string, groups ...string) {
	d.Remove(uid)
	dn := "uid=" + uid + "," + PeopleBase
	d.mu.Lock()
	defer d.mu.Unlock()
	d.entries[dn] = Entry{Password: password, Attrs: map[string][]string{"uid": {uid}, "entryUUID": {id}, "objectClass": {"person"}}}
	for _, g := range groups {
		gdn := "cn=" + g + "," + GroupsBase
		e, ok := d.entries[gdn]
		if !ok {
			e = Entry{Attrs: map[string][]string{"cn": {g}, "objectClass": {"groupOfNames"}}}
		}
		e.Attrs["member"] = append(e.Attrs["member"], dn)
		d.entries[gdn] = e
	}
}

// Remove takes a person away, also from the groups.
func (d *Directory) Remove(uid string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	dn := "uid=" + uid + "," + PeopleBase
	delete(d.entries, dn)
	for _, e := range d.entries {
		if m, ok := e.Attrs["member"]; ok {
			e.Attrs["member"] = slices.DeleteFunc(m, func(v string) bool { return v == dn })
		}
	}
}

// Put adds or replaces an entry.
func (d *Directory) Put(dn string, e Entry) { d.mu.Lock(); defer d.mu.Unlock(); d.entries[dn] = e }

// SetDown makes every answer an error.
func (d *Directory) SetDown(down bool) { d.mu.Lock(); defer d.mu.Unlock(); d.down = down }

// Binds are the names that logged in or tried to.
func (d *Directory) Binds() []string { d.mu.Lock(); defer d.mu.Unlock(); return slices.Clone(d.binds) }

func result(tag ber.Tag, code int64) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	return p
}

func (d *Directory) serve(c net.Conn) {
	who := ""
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, op := p.Children[0].Value, p.Children[1]
		reply := func(r *ber.Packet) {
			m := ber.NewSequence("")
			m.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
			m.AppendChild(r)
			_, _ = c.Write(m.Bytes())
		}
		d.mu.Lock()
		down := d.down
		d.mu.Unlock()
		switch {
		case op.Tag == goldap.ApplicationUnbindRequest:
			return
		case down:
			reply(result(op.Tag+1, goldap.LDAPResultUnavailable))
		case op.Tag == goldap.ApplicationBindRequest:
			dn, pw := op.Children[1].Value.(string), op.Children[2].Data.String()
			code := d.bind(dn, pw)
			who = ""
			if code == 0 && pw != "" {
				who = dn
			}
			reply(result(goldap.ApplicationBindResponse, code))
		case op.Tag == goldap.ApplicationSearchRequest:
			if who != BindDN {
				reply(result(goldap.ApplicationSearchResultDone, goldap.LDAPResultInsufficientAccessRights))
				continue
			}
			for _, e := range d.search(op.Children[0].Value.(string), op.Children[6]) {
				reply(e)
			}
			reply(result(goldap.ApplicationSearchResultDone, 0))
		case op.Tag == goldap.ApplicationExtendedRequest:
			reply(result(goldap.ApplicationExtendedResponse, 0))
			t := tls.Server(c, d.tls)
			if t.Handshake() != nil {
				return
			}
			c = t
		default:
			return
		}
	}
}

func (d *Directory) bind(dn, pw string) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.binds = append(d.binds, dn)
	if pw == "" { // as the real ones do
		return goldap.LDAPResultSuccess
	}
	if e, ok := d.entries[dn]; !ok || e.Password != pw {
		return goldap.LDAPResultInvalidCredentials
	}
	return goldap.LDAPResultSuccess
}

func (d *Directory) search(base string, filter *ber.Packet) []*ber.Packet {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []*ber.Packet
	for dn, e := range d.entries {
		if !strings.HasSuffix(dn, base) || !match(filter, e.Attrs) {
			continue
		}
		p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, goldap.ApplicationSearchResultEntry, nil, "")
		p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, ""))
		attrs := ber.NewSequence("")
		for k, vs := range e.Attrs {
			a := ber.NewSequence("")
			a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, ""))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
			for _, v := range vs {
				set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
			}
			a.AppendChild(set)
			attrs.AppendChild(a)
		}
		p.AppendChild(attrs)
		out = append(out, p)
	}
	return out
}

func match(f *ber.Packet, attrs map[string][]string) bool {
	is := func(c *ber.Packet) bool { return match(c, attrs) }
	switch f.Tag {
	case goldap.FilterAnd:
		return !slices.ContainsFunc(f.Children, func(c *ber.Packet) bool { return !is(c) })
	case goldap.FilterOr:
		return slices.ContainsFunc(f.Children, is)
	case goldap.FilterNot:
		return !is(f.Children[0])
	case goldap.FilterPresent:
		return len(attrs[f.Data.String()]) > 0
	case goldap.FilterEqualityMatch:
		return slices.ContainsFunc(attrs[f.Children[0].Data.String()], func(v string) bool { return strings.EqualFold(v, f.Children[1].Data.String()) })
	}
	return false
}
