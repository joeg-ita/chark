// Package config reads chark.yml.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// FileName is the default name of the configuration file.
const FileName = "chark.yml"

// Config is the content of chark.yml.
type Config struct {
	Scan    Scan                      `yaml:"scan"`
	Plugins map[string]map[string]any `yaml:"plugins"`
	// Path is the file the configuration was read from ("" = defaults only).
	Path string `yaml:"-"`
}

// Scan holds the limits and options of the visit.
type Scan struct {
	// Parallelism is the number of files analyzed at once (0 = number of CPUs).
	Parallelism int `yaml:"parallelism"`
	// MaxDepth is the maximum nesting of archives (jar in war in ear = 2).
	MaxDepth int `yaml:"max_depth"`
	// MaxFileSize: larger files are skipped by the plugins (counted in stats.skipped).
	MaxFileSize ByteSize `yaml:"max_file_size"`
	// MaxNestedSize: a nested archive larger than this, once decompressed, is not opened.
	MaxNestedSize ByteSize `yaml:"max_nested_size"`
	// MaxTotalBytes limits the bytes decompressed from nested archives in the whole scan
	// (protection from zip bombs).
	MaxTotalBytes ByteSize `yaml:"max_total_bytes"`
	// Exclude are glob patterns of paths not visited. A pattern without "/" matches a file
	// or directory name at any level; "dir/**" matches everything under dir.
	Exclude []string `yaml:"exclude"`
	// ArchiveExtensions are the extensions opened as zip archives, in addition to the
	// defaults (jar, war, ear, ...).
	ArchiveExtensions []string `yaml:"archive_extensions"`
}

// Default returns the configuration used when no file exists.
func Default() *Config {
	return &Config{
		Scan: Scan{
			MaxDepth:      8,
			MaxFileSize:   512 << 20,
			MaxNestedSize: 1 << 30,
			MaxTotalBytes: 8 << 30,
			Exclude:       []string{".git", ".hg", ".svn"},
		},
		Plugins: map[string]map[string]any{},
	}
}

// Load reads the configuration. With an explicit path the file must exist; otherwise
// ./chark.yml and then $XDG_CONFIG_HOME/chark/chark.yml are tried, and without either the
// defaults are used.
func Load(path string) (*Config, error) {
	if path == "" {
		for _, p := range candidates() {
			if _, err := os.Stat(p); err == nil {
				path = p
				break
			}
		}
		if path == "" {
			return Default(), nil
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading configuration: %w", err)
	}
	cfg, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.Path = path
	return cfg, nil
}

func candidates() []string {
	out := []string{FileName}
	if dir, err := os.UserConfigDir(); err == nil {
		out = append(out, filepath.Join(dir, "chark", FileName))
	}
	return out
}

// Parse decodes a configuration over the defaults. Unknown keys are an error.
func Parse(b []byte) (*Config, error) {
	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if cfg.Plugins == nil {
		cfg.Plugins = map[string]map[string]any{}
	}
	return cfg, cfg.Validate()
}

// Validate checks the values.
func (c *Config) Validate() error {
	var errs []error
	if c.Scan.Parallelism < 0 {
		errs = append(errs, errors.New("scan.parallelism must be >= 0"))
	}
	if c.Scan.MaxDepth < 0 {
		errs = append(errs, errors.New("scan.max_depth must be >= 0"))
	}
	for name, p := range c.Plugins {
		if v, ok := p["enabled"]; ok {
			if _, isBool := v.(bool); !isBool {
				errs = append(errs, fmt.Errorf("plugins.%s.enabled must be true or false", name))
			}
		}
	}
	return errors.Join(errs...)
}

// PluginEnabled says whether a plugin is enabled by the configuration: the value of
// plugins.<name>.enabled if present, otherwise def.
func (c *Config) PluginEnabled(name string, def bool) bool {
	if v, ok := c.Plugins[name]["enabled"].(bool); ok {
		return v
	}
	return def
}

// PluginConfig returns plugins.<name> without the keys reserved to chark.
func (c *Config) PluginConfig(name string) map[string]any {
	out := map[string]any{}
	for k, v := range c.Plugins[name] {
		if k == "enabled" {
			continue
		}
		out[k] = v
	}
	return out
}

// ByteSize is a size in bytes; in YAML it accepts integers or strings with a unit
// (KB, MB, GB, KiB, MiB, GiB).
type ByteSize int64

// UnmarshalYAML implements yaml.Unmarshaler.
func (b *ByteSize) UnmarshalYAML(n *yaml.Node) error {
	v, err := ParseByteSize(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*b = v
	return nil
}

// ParseByteSize parses "512MiB", "1GB", "1048576".
func ParseByteSize(s string) (ByteSize, error) {
	s = strings.TrimSpace(s)
	units := []struct {
		suffix string
		mul    int64
	}{
		{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}, {"TiB", 1 << 40},
		{"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"TB", 1e12}, {"B", 1},
	}
	mul := int64(1)
	for _, u := range units {
		if strings.HasSuffix(s, u.suffix) {
			mul = u.mul
			s = strings.TrimSpace(strings.TrimSuffix(s, u.suffix))
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	return ByteSize(n * mul), nil
}

// Sample is the commented configuration written by `chark config init`.
const Sample = `# chark configuration. Every key is optional: the values shown are the defaults.
scan:
  parallelism: 0            # files analyzed at once (0 = number of CPUs)
  max_depth: 8              # nesting of archives (jar in war in ear = 2)
  max_file_size: 512MiB     # larger files are skipped
  max_nested_size: 1GiB     # nested archives larger than this are not opened
  max_total_bytes: 8GiB     # bytes decompressed in the whole scan (zip bomb protection)
  exclude: [.git, .hg, .svn]
  archive_extensions: []    # more extensions to open as zip (e.g. [.kar, .nbm])

# plugins.<name>: enabled plus the plugin's own options. "chark plugin list" shows the names.
plugins:
  java:
    include_test_scope: true  # test dependencies of pom.xml, with scope "excluded"
    groups: {}                # artifactId -> groupId for jars without Maven metadata ("acme-*": com.acme)
  python:
    include_unpinned: true    # requirements without ==, listed without version
  npm:
    include_dev: true         # devDependencies, with scope "excluded"
  cyclonedx:
    spec_version: "1.7"       # 1.4, 1.5, 1.6 or 1.7
  # go:
  #   enabled: false
`
