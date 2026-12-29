// Package python catalogs Python packages: installed distributions (*.dist-info/METADATA,
// *.egg-info/PKG-INFO, also inside wheels), requirements files and the lockfiles of Poetry,
// uv and Pipenv; without them, what pyproject.toml, Pipfile, setup.cfg and setup.py ask for.
package python

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/pelletier/go-toml/v2"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "python"

const maxSize = 16 << 20

// Config of the plugin.
type Config struct {
	// IncludeUnpinned lists also the requirements without an exact version (==), without
	// version and with the constraint in the property python:constraint.
	IncludeUnpinned bool `yaml:"include_unpinned"`
}

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	c := Config{IncludeUnpinned: true}
	if err := plugin.DecodeConfig(cfg, &c); err != nil {
		return nil, err
	}
	return &cataloger{cfg: c}, nil
}

type cataloger struct{ cfg Config }

func (*cataloger) Name() string  { return Name }
func (*cataloger) Offline() bool { return true }

func (*cataloger) Match(f plugin.FileInfo) bool {
	name := f.Name()
	dir := path.Base(path.Dir(f.Path))
	switch {
	case name == "METADATA" && strings.HasSuffix(dir, ".dist-info"):
		return true
	case name == "PKG-INFO" && strings.HasSuffix(dir, ".egg-info"):
		return true
	case name == "poetry.lock", name == "uv.lock", name == "Pipfile.lock":
		return true
	case isRequirements(f.Path):
		return true
	case name == "pyproject.toml", name == "Pipfile", name == "setup.cfg", name == "setup.py":
		return locks.Ours(f.Path)
	}
	return false
}

var requirementsRe = regexp.MustCompile(`^(?:.*[-_.])?requirements.*\.txt$`)

// isRequirements accepts requirements-dev.txt, docs-requirements.txt and requirements/dev.txt.
func isRequirements(p string) bool {
	return requirementsRe.MatchString(path.Base(p)) || path.Ext(p) == ".txt" && path.Base(path.Dir(p)) == "requirements"
}

func (c *cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	f := in.File()
	switch name := f.Name(); {
	case name == "METADATA" || name == "PKG-INFO":
		return catalogMetadata(f, b), nil
	case name == "poetry.lock" || name == "uv.lock":
		return catalogTOMLLock(f, b)
	case name == "Pipfile.lock":
		return catalogPipfileLock(f, b)
	case !isRequirements(f.Path):
		return c.catalogManifest(in, b)
	default:
		return c.catalogRequirements(f, b), nil
	}
}

// Normalize returns the PEP 503 normalized name.
func Normalize(name string) string {
	return strings.ToLower(normRe.ReplaceAllString(strings.TrimSpace(name), "-"))
}

var normRe = regexp.MustCompile(`[-_.]+`)

func purl(name, version string) string {
	return packageurl.NewPackageURL(packageurl.TypePyPi, "", Normalize(name), version, nil, "").ToString()
}

func component(f plugin.FileInfo, name, version, method string, conf float64, evidence string) *model.Component {
	return &model.Component{
		Type:       model.TypeLibrary,
		Ecosystem:  "pypi",
		Name:       Normalize(name),
		Version:    version,
		PURL:       purl(name, version),
		Locations:  []string{f.Location},
		FoundBy:    Name,
		Identified: model.Identification{Method: method, Confidence: conf, Evidence: evidence},
	}
}

// catalogMetadata reads the core metadata of an installed distribution (RFC 822 headers).
func catalogMetadata(f plugin.FileInfo, b []byte) *model.Partial {
	h := parseHeaders(b)
	part := &model.Partial{}
	name, version := first(h["Name"]), first(h["Version"])
	if name == "" {
		return part
	}
	c := component(f, name, version, model.IDMetadata, 0.95, f.Name())
	switch {
	case first(h["License-Expression"]) != "":
		c.Licenses = []string{first(h["License-Expression"])}
	case first(h["License"]) != "" && !strings.Contains(first(h["License"]), "\n") && len(first(h["License"])) < 100:
		c.Licenses = []string{first(h["License"])}
	default:
		for _, cl := range h["Classifier"] {
			if lic, ok := strings.CutPrefix(cl, "License :: OSI Approved :: "); ok {
				c.Licenses = append(c.Licenses, lic)
			}
		}
	}
	if reqs := h["Requires-Dist"]; len(reqs) > 0 {
		c.Properties = map[string]string{"python:requires-dist": strings.Join(reqs, "; ")}
	}
	part.AddComponent(c)
	return part
}

func parseHeaders(b []byte) map[string][]string {
	out := map[string][]string{}
	var key string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			break // the body (long description) starts here
		}
		if (line[0] == ' ' || line[0] == '\t') && key != "" {
			vals := out[key]
			vals[len(vals)-1] += "\n" + strings.TrimSpace(line)
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(k)
		out[key] = append(out[key], strings.TrimSpace(v))
	}
	return out
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

var reqRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$`)

func (c *cataloger) catalogRequirements(f plugin.FileInfo, b []byte) *model.Partial {
	part := &model.Partial{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	var cont string
	for sc.Scan() {
		line := cont + sc.Text()
		cont = ""
		if strings.HasSuffix(line, "\\") {
			cont = strings.TrimSuffix(line, "\\")
			continue
		}
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == '-' || strings.Contains(line, "://") {
			continue // comments, options (-r, -e, --hash), direct URLs
		}
		line, _, _ = strings.Cut(line, ";") // environment markers
		if i := strings.Index(line, " --"); i >= 0 {
			line = line[:i] // per-requirement options (--hash)
		}
		m := reqRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		c.add(part, f, requirement{name: m[1], spec: strings.TrimSpace(m[3])})
	}
	return part
}

// pinned returns the version of "==1.2.3" or "===1.2.3" (not "==1.*").
func pinned(spec string) (string, bool) {
	if strings.Contains(spec, ",") {
		return "", false
	}
	for _, op := range []string{"===", "=="} {
		if v, ok := strings.CutPrefix(spec, op); ok {
			v = strings.TrimSpace(v)
			if v != "" && !strings.Contains(v, "*") {
				return v, true
			}
		}
	}
	return "", false
}

type tomlLock struct {
	Package []struct {
		Name     string `toml:"name"`
		Version  string `toml:"version"`
		Category string `toml:"category"` // Poetry 1.x: main or dev
		Optional bool   `toml:"optional"`
		Source   struct {
			Virtual  string `toml:"virtual"`
			Editable string `toml:"editable"`
		} `toml:"source"`
	} `toml:"package"`
}

func catalogTOMLLock(f plugin.FileInfo, b []byte) (*model.Partial, error) {
	var l tomlLock
	if err := toml.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", f.Name(), err)
	}
	part := &model.Partial{}
	for _, p := range l.Package {
		if p.Name == "" || p.Source.Virtual != "" || p.Source.Editable != "" {
			continue // the project itself in uv.lock
		}
		c := component(f, p.Name, p.Version, model.IDMetadata, 0.9, f.Name())
		switch {
		case p.Category == "dev":
			c.Scope = "excluded"
		case p.Optional:
			c.Scope = "optional"
		}
		part.AddComponent(c)
	}
	return part, nil
}

type pipfileLock struct {
	Default map[string]struct {
		Version string `json:"version"`
	} `json:"default"`
	Develop map[string]struct {
		Version string `json:"version"`
	} `json:"develop"`
}

func catalogPipfileLock(f plugin.FileInfo, b []byte) (*model.Partial, error) {
	var l pipfileLock
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("parsing Pipfile.lock: %w", err)
	}
	part := &model.Partial{}
	add := func(m map[string]struct {
		Version string `json:"version"`
	}, scope string) {
		names := make([]string, 0, len(m))
		for n := range m {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			v := strings.TrimPrefix(m[n].Version, "==")
			c := component(f, n, v, model.IDMetadata, 0.9, f.Name())
			c.Scope = scope
			part.AddComponent(c)
		}
	}
	add(l.Default, "")
	add(l.Develop, "excluded")
	return part, nil
}
