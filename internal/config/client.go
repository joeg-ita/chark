package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// FileName is the default name of the configuration file of the client.
const FileName = "chark.yml"

// Client is the content of chark.yml. It never holds credentials.
type Client struct {
	Server  string   `yaml:"server"`
	Project string   `yaml:"project"`
	Exclude []string `yaml:"exclude"`
	// Path is the file the configuration was read from ("" = defaults only).
	Path string `yaml:"-"`
	// Local means that the file was found in the current directory: it may come with the code
	// being scanned, so it is not trusted to say where to send an API key.
	Local bool `yaml:"-"`
}

// DefaultExclude are the paths not sent if the configuration does not say it.
var DefaultExclude = []string{".git", ".hg", ".svn"}

// Dir returns the directory of the user's configuration.
func Dir() (string, error) {
	d, err := os.UserConfigDir()
	return filepath.Join(d, "chark"), err
}

// LoadClient reads the configuration. With an explicit path the file must exist; otherwise
// ./chark.yml and then chark.yml in the user's directory are tried.
func LoadClient(path string) (*Client, error) {
	c := &Client{Exclude: DefaultExclude}
	if path == "" {
		if _, err := os.Stat(FileName); err == nil {
			path, c.Local = FileName, true
		} else if d, err := Dir(); err == nil {
			if p := filepath.Join(d, FileName); exists(p) {
				path = p
			}
		}
		if path == "" {
			return c, nil
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading configuration: %w", err)
	}
	var old struct {
		Scan    any `yaml:"scan"`
		Plugins any `yaml:"plugins"`
	}
	if yaml.Unmarshal(b, &old) == nil && (old.Scan != nil || old.Plugins != nil) {
		return nil, fmt.Errorf("%s: scan and plugins are now configured in %s, on the server", path, ServerFileName)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.Path = path
	return c, nil
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// ClientSample is the commented configuration written by `chark config init`.
const ClientSample = `# chark configuration. Every key is optional.
# server: https://chark.example.com   # or --server, or CHARK_SERVER
# project: web                        # or --project, or CHARK_PROJECT

# Paths of a directory that are not sent to the server, as globs: a name at any level, or
# "dir/**" for everything under dir. The project can exclude more.
exclude: [.git, .hg, .svn]

# No credentials here: use "chark login", or CHARK_API_KEY together with CHARK_SERVER.
`
