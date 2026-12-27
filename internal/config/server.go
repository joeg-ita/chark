package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ServerFileName is the default name of the configuration file of chark-server.
const ServerFileName = "chark-server.yml"

// DatabaseURLEnv is the variable with the URL of the database.
const DatabaseURLEnv = "CHARK_DATABASE_URL"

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
	} `yaml:"auth"`
	Scan    Scan                      `yaml:"scan"`
	Plugins map[string]map[string]any `yaml:"plugins"`
	Path    string                    `yaml:"-"`
}

// DefaultServer returns the configuration used without a file.
func DefaultServer() *Server {
	s := &Server{Listen: "127.0.0.1:8080", Scan: Default().Scan, Plugins: map[string]map[string]any{}}
	s.Database.MaxConns = 10
	s.Auth.SessionTTL = 12 * time.Hour
	s.Auth.APIKeyDefaultTTL = 90 * 24 * time.Hour
	s.Auth.APIKeyMaxTTL = 365 * 24 * time.Hour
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
	if s.Database.MaxConns < 1 {
		errs = append(errs, errors.New("database.max_conns must be > 0"))
	}
	a := s.Auth
	if a.SessionTTL <= 0 || a.APIKeyDefaultTTL <= 0 || a.APIKeyDefaultTTL > a.APIKeyMaxTTL {
		errs = append(errs, errors.New("auth: the durations must be positive and api_key_default_ttl at most api_key_max_ttl"))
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
	return &Config{Scan: s.Scan, Plugins: s.Plugins, Path: s.Path}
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
trusted_proxies: []         # networks whose X-Forwarded-For is believed (e.g. [10.0.0.0/8])

database:
  url_file: ""              # file with the PostgreSQL URL; or set CHARK_DATABASE_URL
  max_conns: 10

auth:
  session_ttl: 12h
  api_key_default_ttl: 2160h  # 90 days
  api_key_max_ttl: 8760h      # one year

scan:
  parallelism: 0            # files analyzed at once in a scan (0 = number of CPUs)
  max_depth: 8              # nesting of archives; projects can only lower it
  max_file_size: 512MiB
  max_nested_size: 1GiB
  max_total_bytes: 8GiB
  exclude: [.git, .hg, .svn]
  archive_extensions: []

# plugins.<name>: enabled plus the plugin's own options.
plugins: {}
`
