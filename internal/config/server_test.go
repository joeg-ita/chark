package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func loadServer(t *testing.T, content string) (*Server, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadServer(p)
}

func TestServerSampleMatchesDefaults(t *testing.T) {
	got, err := loadServer(t, ServerSample)
	if err != nil {
		t.Fatal(err)
	}
	want := DefaultServer()
	got.Path, got.TrustedProxies, got.Scan.ArchiveExtensions = "", nil, nil
	if !reflect.DeepEqual(got, want) {
		t.Errorf("sample %+v\ndefault %+v", got, want)
	}
}

func TestLoadServer(t *testing.T) {
	s, err := loadServer(t, "listen: 0.0.0.0:443\ntls: {cert: c, key: k}\ntrusted_proxies: [10.0.0.0/8]\nauth: {session_ttl: 1h}\nplugins: {npm: {enabled: false}}")
	if err != nil {
		t.Fatal(err)
	}
	if s.Auth.SessionTTL != time.Hour || s.Auth.APIKeyMaxTTL != 365*24*time.Hour || s.TrustedProxies[0].String() != "10.0.0.0/8" {
		t.Errorf("config = %+v", s)
	}
	if s.Engine().PluginEnabled("npm", true) || s.Engine().Scan.MaxDepth != 8 {
		t.Errorf("engine = %+v", s.Engine())
	}
	if s, err := loadServer(t, "scan: {workers: 5, max_depth: 2}\ngit: {allowed_hosts: [github.com]}"); err != nil || s.Scan.Workers != 5 ||
		s.Engine().Scan.MaxDepth != 2 || s.Scan.Queue != 100 || s.Git.AllowedHosts[0] != "github.com" || !s.Git.Enabled {
		t.Errorf("scan and git: %+v, %v", s, err)
	}
	if s, err := loadServer(t, "plugins:"); err != nil || s.Plugins == nil {
		t.Errorf("empty plugins: %v", err)
	}
	t.Chdir(t.TempDir())
	if s, err := LoadServer(""); err != nil || s.Path != "" {
		t.Errorf("without a file: %+v, %v", s, err)
	}
	if err := os.WriteFile(ServerFileName, []byte("insecure_http: true\nlisten: :80"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := LoadServer(""); err != nil || s.Path != ServerFileName {
		t.Errorf("file in the current directory: %+v, %v", s, err)
	}
	if _, err := LoadServer("missing.yml"); err == nil {
		t.Error("missing file accepted")
	}
}

func TestInvalidServer(t *testing.T) {
	for content, msg := range map[string]string{
		"listen: 0.0.0.0:80":                                             "without TLS",
		"listen: :80":                                                    "without TLS",
		"listen: nowhere":                                                "listen",
		"tls: {cert: c}":                                                 "together",
		"database: {url: postgres://x}":                                  "url",
		"database: {max_conns: 0}":                                       "max_conns",
		"auth: {session_ttl: 0s}":                                        "auth",
		"auth: {api_key_default_ttl: 9999h}":                             "api_key_max_ttl",
		"scan: {max_depth: -1}":                                          "max_depth",
		"trusted_proxies: [everybody]":                                   "everybody",
		"auth: {oidc: {client_id: x}}":                                   "issuer is required",
		"auth: {oidc: {issuer: 'http://id.example', client_id: x}}":      "https",
		"auth: {oidc: {issuer: 'https://u:p@id.example', client_id: x}}": "https",
		"auth: {oidc: {issuer: 'https://id.example'}}":                   "client_id",
		"auth: {oidc: {issuer: 'https://id.example', client_id: x, username_claim: ''}}":     "username_claim",
		"auth: {oidc: {issuer: 'https://id.example', client_id: x, redirect_port: 70000}}":   "redirect_port",
		"auth: {oidc: {issuer: 'https://id.example', client_id: x, client_secret: hunter2}}": "client_secret",
		"auth: {ldap: {bind_dn: x}}":                                                          "url is required",
		"auth: {ldap: {url: 'https://x', user_base: x}}":                                      "ldaps://",
		"auth: {ldap: {url: 'ldaps://u:p@x', user_base: x}}":                                  "ldaps://",
		"auth: {ldap: {url: 'ldap://ldap.example', user_base: x}}":                            "in the clear",
		"auth: {ldap: {url: 'ldaps://x', start_tls: true, user_base: x}}":                     "start_tls",
		"auth: {ldap: {url: 'ldaps://x'}}":                                                    "user_base",
		"auth: {ldap: {url: 'ldaps://x', user_base: x, user_filter: (uid=*)}}":                "{username}",
		"auth: {ldap: {url: 'ldaps://x', user_base: x, group_base: x, group_filter: (cn=*)}}": "{dn}",
		"auth: {ldap: {url: 'ldaps://x', user_base: x, refresh_every: 1s}}":                   "refresh_every",
		"auth: {ldap: {url: 'ldaps://x', user_base: x, bind_password: hunter2}}":              "bind_password",
		"web: {public_url: 'http://chark.example'}":                                           "public_url",
		"web: {public_url: 'https://chark.example/a'}":                                        "public_url",
		"data_dir: ''":                        "data_dir",
		"uploads: {max_size: 30GiB}":          "uploads",
		"scan: {workers: 0}":                  "workers",
		"scan: {queue: 0}":                    "queue",
		"scan: {project_queue: -1}":           "project_queue",
		"scan: {max_memory: 1MiB}":            "max_memory",
		"images: {max_size: 0}":               "images.max_size",
		"images: {allowed_hosts: [a/b]}":      "images: \"a/b\"",
		"scan: {timeout: 1ms}":                "timeout",
		"scan: {nope: 1}":                     "nope",
		"git: {max_size: 0}":                  "max_size",
		"git: {allowed_hosts: ['https://x']}": "https://x",
		"git: {private_hosts: [GitHub.com]}":  "GitHub.com",
		"webhooks: {allowed_hosts: [a/b]}":    "webhooks: \"a/b\"",
		"vulndb: {update_every: 5m}":          "update_every",
		"vulndb: {ecosystems: [cobol]}":       "cobol",
		"vulndb: {osv_url: 'ftp://x'}":        "http",
		"vulndb: {kev_url: 'nowhere'}":        "http",
	} {
		if _, err := loadServer(t, content); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%q: %v, want %q", content, err, msg)
		}
	}
	for _, l := range []string{"localhost:1", "[::1]:1", "127.0.0.2:1"} {
		if _, err := loadServer(t, "listen: '"+l+"'"); err != nil {
			t.Errorf("%s: %v", l, err)
		}
	}
}

func TestDatabaseURL(t *testing.T) {
	t.Setenv(DatabaseURLEnv, "")
	s := DefaultServer()
	if _, err := s.DatabaseURL(); err == nil {
		t.Error("no URL accepted")
	}
	s.Database.URLFile = filepath.Join(t.TempDir(), "url")
	if _, err := s.DatabaseURL(); err == nil {
		t.Error("missing file accepted")
	}
	if err := os.WriteFile(s.Database.URLFile, []byte("postgres://file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if u, err := s.DatabaseURL(); u != "postgres://file" || err != nil {
		t.Errorf("from the file: %q, %v", u, err)
	}
	t.Setenv(DatabaseURLEnv, "postgres://env")
	if u, _ := s.DatabaseURL(); u != "postgres://env" {
		t.Errorf("from the environment: %q", u)
	}
}

func TestOIDCSecret(t *testing.T) {
	t.Setenv(OIDCSecretEnv, "")
	s, err := loadServer(t, "auth: {oidc: {issuer: 'https://id.example', client_id: x}}")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.OIDCSecret(); v != "" || err != nil {
		t.Errorf("public client: %q, %v", v, err)
	}
	s.Auth.OIDC.ClientSecretFile = filepath.Join(t.TempDir(), "secret")
	if _, err := s.OIDCSecret(); err == nil {
		t.Error("missing file accepted")
	}
	for content, want := range map[string]string{"file\n": "file", "\n": ""} {
		if err := os.WriteFile(s.Auth.OIDC.ClientSecretFile, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if v, err := s.OIDCSecret(); v != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q, %v", content, v, err)
		}
	}
	t.Setenv(OIDCSecretEnv, "env")
	if v, _ := s.OIDCSecret(); v != "env" {
		t.Errorf("from the environment: %q", v)
	}
}

func TestLDAPPassword(t *testing.T) {
	t.Setenv(LDAPPasswordEnv, "")
	const content = "auth: {ldap: {url: 'ldap://ldap.example', start_tls: true, user_base: x, group_base: y"
	s, err := loadServer(t, content+"}}")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := s.LDAPPassword(); v != "" || err != nil {
		t.Errorf("anonymous: %q, %v", v, err)
	}
	s.Auth.LDAP.BindDN = "cn=chark"
	if _, err := s.LDAPPassword(); err == nil || !strings.Contains(err.Error(), LDAPPasswordEnv) {
		t.Errorf("a name without a password: %v", err)
	}
	s.Auth.LDAP.BindPasswordFile = filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(s.Auth.LDAP.BindPasswordFile, []byte("file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := s.LDAPPassword(); v != "file" || err != nil {
		t.Errorf("from the file: %q, %v", v, err)
	}
	t.Setenv(LDAPPasswordEnv, "env")
	if v, err := s.LDAPPassword(); v != "env" || err != nil {
		t.Errorf("from the environment: %q, %v", v, err)
	}
	for _, u := range []string{"ldap://127.0.0.1:389", "ldap://localhost", "ldaps://ldap.example:1636"} {
		if _, err := loadServer(t, "auth: {ldap: {url: '"+u+"', user_base: x}}"); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestWebRedirect(t *testing.T) {
	for content, want := range map[string]string{"": "", "web: {public_url: 'https://chark.example/'}": "https://chark.example/ui/oidc",
		"web: {public_url: 'http://localhost:8080'}": "http://localhost:8080/ui/oidc", "web: {enabled: false, public_url: 'https://chark.example'}": ""} {
		if s, err := loadServer(t, content); err != nil || s.WebRedirect() != want {
			t.Errorf("%q: %v", content, err)
		}
	}
}
