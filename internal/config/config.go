// Package config reads chark.yml, of the client, and chark-server.yml.
package config

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is what the engine and the plugins need of the configuration.
type Config struct {
	Scan    Scan
	Plugins map[string]map[string]any
	// Path is the file the configuration was read from ("" = defaults only).
	Path string
	// PluginDir is for the sockets of the external plugins ("" = the temporary directory).
	PluginDir string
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
	// MarkTests gives the scope "excluded" to the components that are only in the directories of
	// the tests, so that they do not count for --fail-on.
	MarkTests bool `yaml:"mark_tests"`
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
			MarkTests:     true,
		},
		Plugins: map[string]map[string]any{},
	}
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
		if k == "enabled" || k == "external" {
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
