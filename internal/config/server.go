package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ServerFileName is the default name of the configuration file of chark-server.
const ServerFileName = "chark-server.yml"

// DatabaseURLEnv is the variable with the URL of the database.
const DatabaseURLEnv = "CHARK_DATABASE_URL"

// OIDCSecretEnv holds the secret of the server for the identity provider.
const OIDCSecretEnv = "CHARK_OIDC_CLIENT_SECRET"

// LDAPPasswordEnv holds the password of the account that searches in the directory.
const LDAPPasswordEnv = "CHARK_LDAP_BIND_PASSWORD"

// Server is the content of chark-server.yml.
type Server struct {
	Listen string `yaml:"listen"`
	TLS    struct {
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
	} `yaml:"tls"`
	// InsecureHTTP allows plain HTTP on an address that is not loopback, for a server
	// behind a reverse proxy.
	InsecureHTTP bool `yaml:"insecure_http"`
	// MetricsListen is the address of /metrics, in plain HTTP and without authentication
	// ("" = off).
	MetricsListen string `yaml:"metrics_listen"`
	// TrustedProxies are the networks whose X-Forwarded-For is believed.
	TrustedProxies []netip.Prefix `yaml:"trusted_proxies"`
	Database       struct {
		// URLFile holds the URL of the database. The URL is not accepted here because it
		// may contain a password.
		URLFile  string `yaml:"url_file"`
		MaxConns int32  `yaml:"max_conns"`
	} `yaml:"database"`
	Auth struct {
		SessionTTL       time.Duration `yaml:"session_ttl"`
		APIKeyDefaultTTL time.Duration `yaml:"api_key_default_ttl"`
		APIKeyMaxTTL     time.Duration `yaml:"api_key_max_ttl"`
		OIDC             OIDC          `yaml:"oidc"`
		LDAP             LDAP          `yaml:"ldap"`
	} `yaml:"auth"`
	// DataDir holds the uploads waiting for a scan and the working files of the scans. The
	// servers sharing a database must share it too.
	DataDir string `yaml:"data_dir"`
	// SecretsKeyFile holds the key that encrypts the git credentials and the webhooks ("" = not available).
	SecretsKeyFile string `yaml:"secrets_key_file"`
	Uploads        struct {
		MaxSize  ByteSize `yaml:"max_size"`
		MaxTotal ByteSize `yaml:"max_total"`
		// ProjectTotal is the part of MaxTotal that a project can use (0 = all).
		ProjectTotal ByteSize `yaml:"project_total"`
	} `yaml:"uploads"`
	Scan     ServerScan                `yaml:"scan"`
	Git      Git                       `yaml:"git"`
	Images   Images                    `yaml:"images"`
	VulnDB   VulnDB                    `yaml:"vulndb"`
	Webhooks Webhooks                  `yaml:"webhooks"`
	Web      Web                       `yaml:"web"`
	Plugins  map[string]map[string]any `yaml:"plugins"`
	Path     string                    `yaml:"-"`
}

// ServerScan adds to the options of the visit those of the queue.
type ServerScan struct {
	Scan `yaml:",inline"`
	// Workers is the number of scans run at once by this server.
	Workers int `yaml:"workers"`
	// Queue is the number of scans that can wait, for all the servers together.
	Queue int `yaml:"queue"`
	// ProjectWorkers and ProjectQueue are the part of them for a project (0 = all). The first
	// is for all the servers together.
	ProjectWorkers int           `yaml:"project_workers"`
	ProjectQueue   int           `yaml:"project_queue"`
	Timeout        time.Duration `yaml:"timeout"`
	// Isolate runs each scan in a process of its own, that a hostile file can stop without
	// stopping the server.
	Isolate bool `yaml:"isolate"`
	// MaxMemory limits that process.
	MaxMemory ByteSize `yaml:"max_memory"`
}

// Git controls the scans of remote repositories.
type Git struct {
	Enabled bool `yaml:"enabled"`
	// AllowedHosts, if not empty, are the only hosts that can be cloned from.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// PrivateHosts can have an address that is not public (loopback, private networks).
	PrivateHosts []string `yaml:"private_hosts"`
	// MaxSize limits both the download and the files of a clone.
	MaxSize ByteSize `yaml:"max_size"`
}

// Images controls the scans of the images of containers in a registry.
type Images struct {
	Enabled bool `yaml:"enabled"`
	// AllowedHosts, if not empty, are the only registries that can be used.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// PrivateHosts can have an address that is not public (loopback, private networks).
	PrivateHosts []string `yaml:"private_hosts"`
	// MaxSize limits the compressed layers.
	MaxSize ByteSize `yaml:"max_size"`
}

// Webhooks controls the messages to the services chosen by the projects.
type Webhooks struct {
	Enabled bool `yaml:"enabled"`
	// AllowedHosts, if not empty, are the only hosts that can receive them.
	AllowedHosts []string `yaml:"allowed_hosts"`
	// PrivateHosts can have an address that is not public (loopback, private networks).
	PrivateHosts []string `yaml:"private_hosts"`
}

// Web is the interface for the browser, at /ui/.
type Web struct {
	Enabled bool `yaml:"enabled"`
	// PublicURL is the address of the server for the people, to which the identity provider
	// sends the browser back.
	PublicURL string `yaml:"public_url"`
}

// WebRedirect is the redirect address for the identity provider, "" if the browser cannot use it.
func (s *Server) WebRedirect() string {
	if !s.Web.Enabled || s.Web.PublicURL == "" {
		return ""
	}
	return strings.TrimSuffix(s.Web.PublicURL, "/") + "/ui/oidc"
}

func (w Web) validate() error {
	if w.PublicURL == "" {
		return nil
	}
	u, err := url.Parse(w.PublicURL)
	if err != nil || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return errors.New("web.public_url must be an https URL without a path")
	}
	return nil
}

// LargeEcosystems are left out of the default ones: their data is of hundreds of megabytes.
var LargeEcosystems = []string{"ubuntu", "wolfi"}

// VulnDB says from where and how often the vulnerability data is updated.
type VulnDB struct {
	// UpdateEvery is 0 if only chark-server vulndb update does it.
	UpdateEvery time.Duration `yaml:"update_every"`
	// Recheck compares the last scan of each target with the data that changed.
	Recheck    bool     `yaml:"recheck"`
	Ecosystems []string `yaml:"ecosystems"`
	// The addresses can be those of a mirror; "" turns a source off. OSVURL is the parent of
	// <ecosystem>/all.zip.
	OSVURL  string `yaml:"osv_url"`
	KEVURL  string `yaml:"kev_url"`
	EPSSURL string `yaml:"epss_url"`
	// NVDURL is the parent of nvdcve-2.0-<year>.json.gz.
	NVDURL  string `yaml:"nvd_url"`
	EUVDURL string `yaml:"euvd_url"`
	// Archives of two databases of a community, for composer and gem.
	FriendsOfPHPURL string `yaml:"friendsofphp_url"`
	RubySecURL      string `yaml:"rubysec_url"`
}

// DefaultServer returns the configuration used without a file.
func DefaultServer() *Server {
	s := &Server{Listen: "127.0.0.1:8080", DataDir: "/var/lib/chark", Plugins: map[string]map[string]any{},
		Scan:     ServerScan{Scan: Default().Scan, Workers: 2, Queue: 100, ProjectQueue: 50, Timeout: 30 * time.Minute, Isolate: true, MaxMemory: 2 << 30},
		Git:      Git{Enabled: true, AllowedHosts: []string{}, PrivateHosts: []string{}, MaxSize: 2 << 30},
		Images:   Images{Enabled: true, AllowedHosts: []string{}, PrivateHosts: []string{}, MaxSize: 2 << 30},
		Webhooks: Webhooks{Enabled: true, AllowedHosts: []string{}, PrivateHosts: []string{}},
		Web:      Web{Enabled: true},
		VulnDB: VulnDB{Recheck: true, Ecosystems: []string{"maven", "golang", "pypi", "npm", "nuget", "composer", "cargo", "gem", "pub", "hex", "swift", "github", "debian", "alpine", "redhat", "rocky", "almalinux"},
			OSVURL:          "https://osv-vulnerabilities.storage.googleapis.com",
			KEVURL:          "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			EPSSURL:         "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
			NVDURL:          "https://nvd.nist.gov/feeds/json/cve/2.0",
			EUVDURL:         "https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping",
			FriendsOfPHPURL: "https://codeload.github.com/FriendsOfPHP/security-advisories/zip/refs/heads/master",
			RubySecURL:      "https://codeload.github.com/rubysec/ruby-advisory-db/zip/refs/heads/master"}}
	s.Uploads.MaxSize, s.Uploads.MaxTotal, s.Uploads.ProjectTotal = 2<<30, 20<<30, 10<<30
	s.Database.MaxConns = 10
	s.Auth.SessionTTL = 12 * time.Hour
	s.Auth.APIKeyDefaultTTL = 90 * 24 * time.Hour
	s.Auth.APIKeyMaxTTL = 365 * 24 * time.Hour
	s.Auth.OIDC = OIDC{UsernameClaim: "preferred_username", Scopes: []string{"profile", "email"}}
	s.Auth.LDAP = LDAP{UserFilter: "(uid={username})", UsernameAttribute: "uid", IDAttribute: "entryUUID", GroupFilter: "(member={dn})", GroupAttribute: "cn", RefreshEvery: 15 * time.Minute}
	return s
}

// LoadServer reads the configuration of the server: the given file, which must exist, or
// ./chark-server.yml if present, otherwise the defaults.
func LoadServer(path string) (*Server, error) {
	if path == "" {
		if _, err := os.Stat(ServerFileName); err != nil {
			return DefaultServer(), nil
		}
		path = ServerFileName
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading configuration: %w", err)
	}
	s := DefaultServer()
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(s); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s.Path = path
	if s.Plugins == nil {
		s.Plugins = map[string]map[string]any{}
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Validate checks the values.
func (s *Server) Validate() error {
	errs := []error{s.Engine().Validate()}
	host, _, err := net.SplitHostPort(s.Listen)
	if err != nil {
		errs = append(errs, fmt.Errorf("listen: %w", err))
	}
	if (s.TLS.Cert == "") != (s.TLS.Key == "") {
		errs = append(errs, errors.New("tls.cert and tls.key must be set together"))
	}
	if err == nil && s.TLS.Cert == "" && !s.InsecureHTTP && !isLoopback(host) {
		errs = append(errs, fmt.Errorf("listen: %q is reachable from other machines without TLS: set tls, or insecure_http behind a reverse proxy", s.Listen))
	}
	if s.MetricsListen != "" {
		if _, _, err := net.SplitHostPort(s.MetricsListen); err != nil {
			errs = append(errs, fmt.Errorf("metrics_listen: %w", err))
		}
	}
	if s.Database.MaxConns < 1 {
		errs = append(errs, errors.New("database.max_conns must be > 0"))
	}
	a := s.Auth
	if a.SessionTTL <= 0 || a.APIKeyDefaultTTL <= 0 || a.APIKeyDefaultTTL > a.APIKeyMaxTTL {
		errs = append(errs, errors.New("auth: the durations must be positive and api_key_default_ttl at most api_key_max_ttl"))
	}
	errs = append(errs, a.OIDC.validate(), a.LDAP.validate(), s.Web.validate())
	if s.DataDir == "" {
		errs = append(errs, errors.New("data_dir is required"))
	}
	if s.Uploads.MaxSize < 1 || s.Uploads.MaxTotal < s.Uploads.MaxSize {
		errs = append(errs, errors.New("uploads: max_size must be > 0 and at most max_total"))
	}
	if s.Scan.ProjectWorkers < 0 || s.Scan.ProjectQueue < 0 || s.Uploads.ProjectTotal < 0 {
		errs = append(errs, errors.New("scan.project_workers, scan.project_queue and uploads.project_total must be >= 0"))
	}
	if s.Scan.MaxMemory < 256<<20 {
		errs = append(errs, errors.New("scan.max_memory must be at least 256MiB"))
	}
	if s.Scan.Workers < 1 || s.Scan.Queue < 1 || s.Scan.Timeout < time.Second {
		errs = append(errs, errors.New("scan: workers and queue must be > 0 and timeout at least 1s"))
	}
	if s.Git.MaxSize < 1 || s.Images.MaxSize < 1 {
		errs = append(errs, errors.New("git.max_size and images.max_size must be > 0"))
	}
	for key, hosts := range map[string][]string{"git": slices.Concat(s.Git.AllowedHosts, s.Git.PrivateHosts),
		"images":   slices.Concat(s.Images.AllowedHosts, s.Images.PrivateHosts),
		"webhooks": slices.Concat(s.Webhooks.AllowedHosts, s.Webhooks.PrivateHosts)} {
		for _, h := range hosts {
			if h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, "/:*@ ") {
				errs = append(errs, fmt.Errorf("%s: %q is not a lower-case host name without scheme and port", key, h))
			}
		}
	}
	if d := s.VulnDB.UpdateEvery; d != 0 && d < time.Hour {
		errs = append(errs, errors.New("vulndb.update_every must be 0 or at least 1h"))
	}
	for _, e := range s.VulnDB.Ecosystems {
		if !slices.Contains(slices.Concat(DefaultServer().VulnDB.Ecosystems, LargeEcosystems), e) {
			errs = append(errs, fmt.Errorf("vulndb.ecosystems: unknown ecosystem %q", e))
		}
	}
	for _, v := range []string{s.VulnDB.OSVURL, s.VulnDB.KEVURL, s.VulnDB.EPSSURL, s.VulnDB.NVDURL, s.VulnDB.EUVDURL, s.VulnDB.FriendsOfPHPURL, s.VulnDB.RubySecURL} {
		// The value is not shown: it may contain a password.
		if u, err := url.Parse(v); v != "" && (err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http") {
			errs = append(errs, errors.New("vulndb: the addresses must be http or https URLs"))
			break
		}
	}
	return errors.Join(errs...)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// Engine returns the part of the configuration that concerns the scans.
func (s *Server) Engine() *Config {
	return &Config{Scan: s.Scan.Scan, Plugins: s.Plugins, Path: s.Path, PluginDir: filepath.Join(s.DataDir, "plugins")}
}

// OIDC is the identity provider with which people can log in; none without an issuer.
type OIDC struct {
	Issuer           string `yaml:"issuer"`
	ClientID         string `yaml:"client_id"`
	ClientSecretFile string `yaml:"client_secret_file"`
	UsernameClaim    string `yaml:"username_claim"`
	// GroupsClaim has the names of the groups, whose roles are given with chark group.
	GroupsClaim  string   `yaml:"groups_claim"`
	Scopes       []string `yaml:"scopes"`
	CreateUsers  bool     `yaml:"create_users"`
	RedirectPort int      `yaml:"redirect_port"`
}

func (o OIDC) validate() error {
	if o.Issuer == "" {
		if o.ClientID != "" || o.ClientSecretFile != "" || o.CreateUsers {
			return errors.New("auth.oidc: issuer is required")
		}
		return nil
	}
	u, err := url.Parse(o.Issuer)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return errors.New("auth.oidc: the issuer must be an https URL")
	}
	if o.ClientID == "" || o.UsernameClaim == "" {
		return errors.New("auth.oidc: client_id and username_claim are required")
	}
	if o.RedirectPort < 0 || o.RedirectPort > 65535 {
		return errors.New("auth.oidc: redirect_port must be a port, or 0 for any")
	}
	return nil
}

// OIDCSecret returns the secret for the identity provider, from the environment or from
// auth.oidc.client_secret_file; "" for a public client.
func (s *Server) OIDCSecret() (string, error) {
	return secret("auth.oidc.client_secret_file", OIDCSecretEnv, s.Auth.OIDC.ClientSecretFile)
}

// secret reads the variable or, without it, the file.
func secret(key, env, file string) (string, error) {
	if v := os.Getenv(env); v != "" || file == "" {
		return v, nil
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	v := strings.TrimSpace(string(b))
	if v == "" {
		return "", fmt.Errorf("%s: the file is empty", key)
	}
	return v, nil
}

// LDAP is the directory with whose passwords people can log in; none without a URL.
type LDAP struct {
	URL              string `yaml:"url"`
	StartTLS         bool   `yaml:"start_tls"`
	CAFile           string `yaml:"ca_file"`
	BindDN           string `yaml:"bind_dn"`
	BindPasswordFile string `yaml:"bind_password_file"`

	UserBase          string `yaml:"user_base"`
	UserFilter        string `yaml:"user_filter"`
	UsernameAttribute string `yaml:"username_attribute"`
	IDAttribute       string `yaml:"id_attribute"`
	GroupBase         string `yaml:"group_base"`
	GroupFilter       string `yaml:"group_filter"`
	GroupAttribute    string `yaml:"group_attribute"`
	CreateUsers       bool   `yaml:"create_users"`
	// RefreshEvery is how often the groups of who has a session are read again.
	RefreshEvery time.Duration `yaml:"refresh_every"`
}

func (l LDAP) validate() error {
	if l.URL == "" {
		if l.BindDN != "" || l.UserBase != "" || l.GroupBase != "" || l.CreateUsers {
			return errors.New("auth.ldap: url is required")
		}
		return nil
	}
	u, err := url.Parse(l.URL)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "ldaps" && u.Scheme != "ldap" {
		return errors.New("auth.ldap: the url must be ldaps://host or ldap://host, with the port if it is not the usual one")
	}
	switch {
	case u.Scheme == "ldap" && !l.StartTLS && !isLoopback(u.Hostname()):
		return errors.New("auth.ldap: the passwords would travel in the clear: use ldaps:// or start_tls")
	case u.Scheme == "ldaps" && l.StartTLS:
		return errors.New("auth.ldap: start_tls is for ldap://, not for ldaps://")
	case l.UserBase == "" || l.UsernameAttribute == "" || l.IDAttribute == "":
		return errors.New("auth.ldap: user_base, username_attribute and id_attribute are required")
	case !strings.Contains(l.UserFilter, "{username}"):
		return errors.New("auth.ldap: user_filter must contain {username}")
	case l.GroupBase != "" && (l.GroupAttribute == "" || !strings.Contains(l.GroupFilter, "{dn}") && !strings.Contains(l.GroupFilter, "{username}")):
		return errors.New("auth.ldap: group_filter must contain {dn} or {username}, and group_attribute is required")
	case l.RefreshEvery != 0 && l.RefreshEvery < time.Minute:
		return errors.New("auth.ldap: refresh_every must be 0 or at least 1m")
	}
	return nil
}

// LDAPPassword returns the password of auth.ldap.bind_dn, from the environment or from
// auth.ldap.bind_password_file; "" for an anonymous search.
func (s *Server) LDAPPassword() (string, error) {
	l := s.Auth.LDAP
	if l.URL == "" || l.BindDN == "" {
		return "", nil
	}
	v, err := secret("auth.ldap.bind_password_file", LDAPPasswordEnv, l.BindPasswordFile)
	if err == nil && v == "" {
		// A name without a password would be an anonymous login that seems to work.
		err = fmt.Errorf("auth.ldap: bind_dn needs a password: set %s or bind_password_file", LDAPPasswordEnv)
	}
	return v, err
}

// DatabaseURL returns the URL from the environment or from database.url_file.
func (s *Server) DatabaseURL() (string, error) {
	if u := os.Getenv(DatabaseURLEnv); u != "" {
		return u, nil
	}
	if s.Database.URLFile == "" {
		return "", fmt.Errorf("no database: set %s or database.url_file", DatabaseURLEnv)
	}
	b, err := os.ReadFile(s.Database.URLFile)
	if err != nil {
		return "", fmt.Errorf("database.url_file: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// ServerSample is the commented configuration written by `chark-server config init`.
const ServerSample = `# chark-server configuration. Every key is optional: the values shown are the defaults.
listen: 127.0.0.1:8080
tls: {cert: "", key: ""}    # required to listen on other addresses, unless insecure_http
insecure_http: false        # plain HTTP behind a reverse proxy that handles TLS
metrics_listen: ""          # address of /metrics for Prometheus, without authentication (e.g. 127.0.0.1:9090)
trusted_proxies: []         # networks whose X-Forwarded-For is believed (e.g. [10.0.0.0/8])

database:
  url_file: ""              # file with the PostgreSQL URL; or set CHARK_DATABASE_URL
  max_conns: 10

auth:
  session_ttl: 12h
  api_key_default_ttl: 2160h  # 90 days
  api_key_max_ttl: 8760h      # one year
  oidc:                       # people log in with an identity provider, besides the passwords
    issuer: ""                # e.g. https://id.example.com/realms/acme; none if empty
    client_id: ""             # register http://127.0.0.1/callback as redirect address, with any port
    client_secret_file: ""    # or set CHARK_OIDC_CLIENT_SECRET; neither for a public client
    username_claim: preferred_username  # or email, if the provider says that it is verified
    groups_claim: ""          # claim with the groups of the person, e.g. groups or realm_access.roles
    scopes: [profile, email]  # besides openid; some providers want one for the groups
    create_users: false       # true: whoever the provider lets in becomes a user, without roles
    redirect_port: 0          # port of the redirect address, if the provider wants a fixed one
  ldap:                       # people log in with the password that they have in a directory
    url: ""                   # e.g. ldaps://ldap.example.com; none if empty
    start_tls: false          # for ldap://, that is refused without it
    ca_file: ""               # PEM of the authority, if it is not one of the system
    bind_dn: ""               # account that searches, read only; empty = anonymous
    bind_password_file: ""    # or set CHARK_LDAP_BIND_PASSWORD
    user_base: ""             # e.g. ou=people,dc=example,dc=com
    user_filter: (uid={username})  # Active Directory: (&(objectClass=user)(sAMAccountName={username}))
    username_attribute: uid   # Active Directory: sAMAccountName
    id_attribute: entryUUID   # what does not change with the name; Active Directory: objectGUID
    group_base: ""            # e.g. ou=groups,dc=example,dc=com; the groups are ignored if empty
    group_filter: (member={dn})    # or (memberUid={username})
    group_attribute: cn       # name of the group; dn for the whole name
    create_users: false       # true: whoever the directory lets in becomes a user, without roles
    refresh_every: 15m        # who has a session: reads the groups again, and logs out who is gone; 0s = never

data_dir: /var/lib/chark    # pending uploads and working files; shared by the servers of a database
secrets_key_file: ""        # key for the git credentials and the webhooks of the projects: openssl rand -hex 32

uploads:
  max_size: 2GiB
  max_total: 20GiB          # disk space for the uploads waiting for a scan
  project_total: 10GiB      # the part of it for a project (0 = all)

scan:
  workers: 2                # scans run at once by this server
  queue: 100                # scans that can wait
  project_workers: 0        # scans of a project run at once, by all the servers (0 = no limit): the projects take turns anyway
  project_queue: 50         # scans of a project that can wait (0 = no limit)
  timeout: 30m              # longest duration of a scan, clone included
  isolate: true             # each scan in a process of its own, without the database and the secrets
  max_memory: 2GiB          # of that process: a scan that needs more fails, the server goes on
  parallelism: 0            # files analyzed at once in a scan (0 = number of CPUs)
  max_depth: 8              # nesting of archives; projects can only lower it
  max_file_size: 512MiB
  max_nested_size: 1GiB
  max_total_bytes: 8GiB
  exclude: [.git, .hg, .svn]
  archive_extensions: []
  mark_tests: true          # what is only in the directories of the tests does not count for --fail-on

# Scans of remote repositories, https only. Private addresses are refused.
git:
  enabled: true
  allowed_hosts: []         # if not empty, the only hosts allowed (e.g. [github.com])
  private_hosts: []         # hosts that can have a private address (e.g. [git.corp.example])
  max_size: 2GiB            # of a clone

# Images of containers in a registry, https only. Private addresses are refused.
images:
  enabled: true
  allowed_hosts: []         # if not empty, the only registries allowed (e.g. [docker.io, ghcr.io])
  private_hosts: []         # registries that can have a private address (e.g. [registry.corp.example])
  max_size: 2GiB            # of the compressed layers

# Messages to the services chosen by the projects, https only. Private addresses are refused.
webhooks:
  enabled: true             # they also need secrets_key_file
  allowed_hosts: []         # if not empty, the only hosts allowed (e.g. [hooks.slack.com])
  private_hosts: []         # hosts that can have a private address (e.g. [chat.corp.example])

# Pages for the browser, at /ui/.
web:
  enabled: true
  public_url: ""            # e.g. https://chark.example.com; only to log in there with the identity provider

# Public databases of vulnerabilities, copied in the database. The scans never use the network.
vulndb:
  update_every: 0s          # e.g. 24h; 0s = only with chark-server vulndb update
  recheck: true             # after an update, compares again the last scan of each target
  ecosystems: [maven, golang, pypi, npm, nuget, composer, cargo, gem, pub, hex, swift, github, debian, alpine, redhat, rocky, almalinux]
                            # also ubuntu (1 GB to download) and wolfi (350 MB)
  # The addresses can be those of a mirror; "" turns a source off.
  osv_url: https://osv-vulnerabilities.storage.googleapis.com
  kev_url: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  epss_url: https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
  nvd_url: https://nvd.nist.gov/feeds/json/cve/2.0   # vulnerabilities of C and C++; severity and CWE that the advisories do not say
  euvd_url: https://euvdservices.enisa.europa.eu/api/dump/cve-euvd-mapping   # European identifiers
  # Advisories of two communities, for PHP and Ruby.
  friendsofphp_url: https://codeload.github.com/FriendsOfPHP/security-advisories/zip/refs/heads/master
  rubysec_url: https://codeload.github.com/rubysec/ruby-advisory-db/zip/refs/heads/master

# plugins.<name>: enabled plus the plugin's own options. For example:
#   java: {groups: {"acme-*": com.acme}}   # groupId of the jars without Maven metadata
#   java: {central_lookup: true}           # looks for them by SHA-1 on Maven Central: uses the network
#   npm: {include_dev: false}              # default true: devDependencies have the scope "excluded"
#   cyclonedx: {spec_version: "1.6"}
# A plugin can be a program of its own. It runs with the permissions of the server: use one that
# you trust, in a file that only the administrator can change.
#   composer: {external: {command: /opt/chark/chark-plugin-composer, sha256: <sha256sum of the file>}}
plugins: {}
`
