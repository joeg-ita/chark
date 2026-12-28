// Package egress limits where the server connects to when the address comes from its users: it
// must not become a way to reach the internal network.
package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Reasons why a connection is refused.
var (
	ErrHost      = errors.New("this server does not allow connections to this host")
	ErrNotPublic = errors.New("the host does not have a public address")
)

// Dialer connects only to public addresses.
type Dialer struct {
	// AllowedHosts, if not empty, are the only hosts reachable.
	AllowedHosts []string
	// PrivateHosts can have an address that is not public.
	PrivateHosts []string
}

var hostPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,252}[a-z0-9])?(:[1-9][0-9]{0,4})?$`)

// Host returns the canonical form of a host with an optional port: lower case, without the
// default port of https.
func Host(host string) (canonical string, ok bool) {
	h := strings.TrimSuffix(strings.ToLower(host), ":443")
	return h, hostPattern.MatchString(h) && !strings.Contains(h, "..")
}

func hostname(h string) string { return strings.TrimSuffix(strings.ToLower(h), ".") }

// Allowed reports whether a host, without the port, can be reached.
func (d Dialer) Allowed(host string) bool {
	return len(d.AllowedHosts) == 0 || slices.Contains(d.AllowedHosts, hostname(host))
}

// notPublic are the ranges, besides those known to netip, that must not be reached.
var notPublic = func() (out []netip.Prefix) {
	for _, p := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		// In IPv6 only 2000::/3 is public; these parts of it embed an IPv4 address or are reserved.
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

var global6 = netip.MustParsePrefix("2000::/3")

func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Is6() && !global6.Contains(a) {
		return false
	}
	return !slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(a) })
}

// DialContext is for a http.Transport without a proxy, which would connect on our behalf. The
// check is made on the address being connected to, after the name was resolved: redirects and
// DNS answers that change do not get around it.
func (d Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !d.Allowed(host) {
		return nil, ErrHost
	}
	nd := net.Dialer{Timeout: 30 * time.Second}
	if !slices.Contains(d.PrivateHosts, hostname(host)) {
		nd.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !public(ap.Addr()) {
				return ErrNotPublic
			}
			return nil
		}
	}
	return nd.DialContext(ctx, network, addr)
}
