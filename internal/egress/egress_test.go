package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestPublicAddress(t *testing.T) {
	for _, a := range []string{"140.82.121.4", "1.1.1.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"} {
		if !public(netip.MustParseAddr(a)) {
			t.Errorf("%s is public", a)
		}
	}
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "0.1.2.3",
		"198.18.0.1", "192.0.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "2001:0:1::", "2001:db8::1", "::127.0.0.1"} {
		if public(netip.MustParseAddr(a)) {
			t.Errorf("%s is not public", a)
		}
	}
}

func TestHost(t *testing.T) {
	for in, want := range map[string]string{"GitHub.com:443": "github.com", "git.corp.example:8443": "git.corp.example:8443", "a": "a"} {
		if got, ok := Host(in); !ok || got != want {
			t.Errorf("%s: %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "[::1]", "a..b", "h:0", "a b", "a@b", "-a", "a/b"} {
		if got, ok := Host(in); ok {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	byName := strings.Replace(addr, "127.0.0.1", "localhost", 1)
	for _, c := range []struct {
		name, addr string
		d          Dialer
		want       error
	}{
		{"private", addr, Dialer{}, ErrNotPublic},
		{"name of a private address", byName, Dialer{PrivateHosts: []string{"127.0.0.1"}}, ErrNotPublic},
		{"declared private", addr, Dialer{PrivateHosts: []string{"127.0.0.1"}}, nil},
		{"not allowed", addr, Dialer{AllowedHosts: []string{"example.com"}, PrivateHosts: []string{"127.0.0.1"}}, ErrHost},
		{"allowed but private", addr, Dialer{AllowedHosts: []string{"127.0.0.1"}}, ErrNotPublic},
	} {
		conn, err := c.d.DialContext(context.Background(), "tcp", c.addr)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if conn != nil {
			conn.Close()
		}
	}
	if _, err := (Dialer{}).DialContext(context.Background(), "tcp", "no port"); err == nil {
		t.Error("address without a port")
	}
}
