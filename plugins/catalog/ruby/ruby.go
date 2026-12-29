// Package ruby catalogs RubyGems packages: Gemfile.lock (without it, what Gemfile and the
// specification of the project ask for), the specifications of the installed
// gems and .gem files.
package ruby

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
	"gopkg.in/yaml.v3"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "ruby"

const maxSize = 16 << 20

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string  { return Name }
func (cataloger) Offline() bool { return true }

func (cataloger) Match(f plugin.FileInfo) bool {
	switch f.Name() {
	case "Gemfile.lock", "gems.locked":
		return true
	case "Gemfile", "gems.rb":
		return locks.Ours(f.Path)
	}
	switch f.Ext() {
	case ".gem":
		return true
	case ".gemspec":
		return isInstalled(f.Path) || locks.Ours(f.Path)
	}
	return false
}

// isInstalled reports whether RubyGems wrote a specification: the others are source code,
// evaluated when the gem is built.
func isInstalled(p string) bool {
	d := path.Dir(p)
	return path.Base(d) == "specifications" || path.Base(d) == "default" && path.Base(path.Dir(d)) == "specifications"
}

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	f := in.File()
	if f.Ext() == ".gem" {
		return catalogGem(in)
	}
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	switch {
	case f.Name() == "Gemfile" || f.Name() == "gems.rb" || f.Ext() == ".gemspec" && !isInstalled(f.Path):
		return catalogManifest(in, b)
	case f.Ext() == ".gemspec":
		return catalogSpec(f, b), nil
	}
	return catalogLock(f, b), nil
}

func component(f plugin.FileInfo, name, version, platform string, confidence float64) *model.Component {
	var q packageurl.Qualifiers
	if platform != "" && platform != "ruby" {
		q = packageurl.Qualifiers{{Key: "platform", Value: platform}}
	}
	return &model.Component{
		Type: model.TypeLibrary, Ecosystem: "gem", Name: name, Version: version,
		PURL:      packageurl.NewPackageURL(packageurl.TypeGem, "", name, version, q, "").ToString(),
		Locations: []string{f.Location}, FoundBy: Name,
		Identified: model.Identification{Method: model.IDMetadata, Confidence: confidence, Evidence: f.Name()},
	}
}

// lockedRe matches "    nokogiri (1.16.0-x86_64-linux)": four spaces, those with six are what
// a gem depends on. The platform comes after a dash, that a version in a lock never has.
var lockedRe = regexp.MustCompile(`^    ([^\s(]+) \(([^\s()-]+)(?:-([^\s()]+))?\)$`)

var checksumRe = regexp.MustCompile(`^  ([^\s(]+) \(([^\s()]+)\) sha256=([0-9a-f]{64})$`)

func catalogLock(f plugin.FileInfo, b []byte) *model.Partial {
	part := &model.Partial{}
	byName := map[string]*model.Component{}
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), " \r")
		if line != "" && line[0] != ' ' {
			section = line
			continue
		}
		if m := lockedRe.FindStringSubmatch(line); m != nil && (section == "GEM" || section == "GIT") { // PATH is the project itself
			c := part.AddComponent(component(f, m[1], m[2], m[3], 0.9))
			version := m[2]
			if m[3] != "" {
				version += "-" + m[3]
			}
			byName[m[1]+" "+version] = c
		}
		if m := checksumRe.FindStringSubmatch(line); m != nil && section == "CHECKSUMS" {
			if c := byName[m[1]+" "+m[2]]; c != nil {
				c.Hashes = map[string]string{"SHA-256": m[3]}
			}
		}
	}
	return part
}

var (
	// "# stub: name version platform directories", written by RubyGems when it installs.
	stubRe    = regexp.MustCompile(`(?m)^# stub: (\S+) (\S+) (\S+)`)
	licenseRe = regexp.MustCompile(`(?m)^\s*s\.licenses = \[([^\]]*)\]`)
	quotedRe  = regexp.MustCompile(`"([^"]+)"`)
)

func catalogSpec(f plugin.FileInfo, b []byte) *model.Partial {
	part := &model.Partial{}
	m := stubRe.FindSubmatch(b)
	if m == nil {
		return part
	}
	c := component(f, string(m[1]), string(m[2]), string(m[3]), 0.95)
	if l := licenseRe.FindSubmatch(b); l != nil {
		for _, q := range quotedRe.FindAllSubmatch(l[1], -1) {
			c.Licenses = append(c.Licenses, string(q[1]))
		}
	}
	part.AddComponent(c)
	return part
}

// catalogGem reads metadata.gz in a .gem, which is a tar.
func catalogGem(in plugin.Input) (*model.Partial, error) {
	r, err := in.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	for tr := tar.NewReader(r); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("not a gem: it has no metadata.gz")
		} else if err != nil {
			return nil, fmt.Errorf("reading the gem: %w", err)
		}
		if h.Name != "metadata.gz" {
			continue
		}
		zr, err := gzip.NewReader(tr)
		if err != nil {
			return nil, fmt.Errorf("metadata.gz: %w", err)
		}
		b, err := io.ReadAll(io.LimitReader(zr, maxSize+1))
		if err != nil || len(b) > maxSize {
			return nil, fmt.Errorf("metadata.gz: damaged, or over %d bytes", maxSize)
		}
		var spec struct {
			Name    string `yaml:"name"`
			Version struct {
				Version string `yaml:"version"`
			} `yaml:"version"`
			Platform string   `yaml:"platform"`
			Licenses []string `yaml:"licenses"`
		}
		if err := yaml.Unmarshal(b, &spec); err != nil {
			return nil, fmt.Errorf("metadata.gz: %w", err)
		}
		part := &model.Partial{}
		if spec.Name != "" {
			c := component(in.File(), spec.Name, spec.Version.Version, spec.Platform, 0.95)
			c.Licenses = spec.Licenses
			part.AddComponent(c)
		}
		return part, nil
	}
}
