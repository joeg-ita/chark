package cli

import (
	"strings"
	"testing"

	"github.com/joeg-ita/chark/internal/config"
	"github.com/joeg-ita/chark/internal/ldap/ldaptest"
)

func TestGroups(t *testing.T) {
	dir := ldaptest.NewTLS(t)
	dir.Person("ada", "1", "directory", "Developers", "Auditors")
	t.Setenv(config.LDAPPasswordEnv, ldaptest.BindPassword)
	ca := write(t, t.TempDir()+"/ca.pem", string(dir.CA))
	log := server(t, "auth: {ldap: {url: 'ldaps://"+dir.Addr+"', ca_file: "+ca+", bind_dn: '"+ldaptest.BindDN+"', user_base: '"+ldaptest.PeopleBase+
		"', group_base: '"+ldaptest.GroupsBase+"'}}\n")
	ok(t, password, "login", "-u", "root")
	ok(t, "", "project", "create", "web")
	ok(t, "", "user", "create", "ada", "--ldap")
	if out := ok(t, "", "group", "set-role", "ldap:Auditors", "auditor"); !strings.Contains(out, "ldap:Auditors is now auditor") {
		t.Errorf("%q", out)
	}
	ok(t, "", "-p", "web", "member", "set-group", "ldap:developers", "scanner")
	refused(t, "oidc:NAME or ldap:NAME", "group", "set-role", "developers", "auditor")
	refused(t, "unknown global role", "group", "set-role", "ldap:developers", "viewer")

	if out := ok(t, "directory", "login", "-u", "ADA"); !strings.HasPrefix(out, "ada logged in") {
		t.Errorf("%q", out)
	}
	out := ok(t, "", "whoami")
	for _, want := range []string{"role by group  auditor", "group          developers", "web (scanner)"} {
		if !strings.Contains(out, want) {
			t.Errorf("whoami: %q, want %q", out, want)
		}
	}
	ok(t, password, "login", "-u", "root")
	if out := ok(t, "", "group", "list"); !strings.Contains(out, "ldap:auditors  auditor  1") {
		t.Errorf("list: %q", out)
	}
	if out := ok(t, "", "-p", "web", "member", "groups"); !strings.Contains(out, "ldap:developers  scanner  1") {
		t.Errorf("members: %q", out)
	}
	ok(t, "", "group", "set-role", "ldap:auditors", "none")
	ok(t, "", "-p", "web", "member", "remove-group", "ldap:developers")
	refused(t, "not found", "-p", "web", "member", "remove-group", "ldap:developers")
	ok(t, password+"\n", "user", "create", "bob")
	ok(t, "", "user", "set-ldap", "bob")
	if out := ok(t, "", "user", "list"); strings.Count(out, "ldap") != 2 {
		t.Errorf("users: %q", out)
	}
	if strings.Contains(log.String(), ldaptest.BindPassword) || strings.Contains(log.String(), "password=") {
		t.Error("a password is in the log")
	}
}
