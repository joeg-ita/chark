package python

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/joeg-ita/chark/internal/locks"
	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// requirement is what a project asks for.
type requirement struct{ name, spec, scope string }

// catalogManifest lists what a project without a lock file asks for. The versions are chosen
// when it is installed.
func (c *cataloger) catalogManifest(in plugin.Input, b []byte) (*model.Partial, error) {
	f := in.File()
	dir := path.Dir(f.Path)
	if locks.Covered(in.Tree(), dir, []string{"uv.lock"}, "pyproject.toml", "[tool.uv.workspace]") || locks.Here(in.Tree(), dir, "poetry.lock", "Pipfile.lock", "requirements.txt") {
		return nil, nil // it says more
	}
	var all []requirement
	var err error
	switch f.Name() {
	case "pyproject.toml":
		all, err = pyproject(b)
	case "Pipfile":
		all, err = pipfile(b)
	case "setup.cfg":
		all = setupCfg(string(b))
	default:
		all, err = setupPy(string(b))
	}
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", f.Name(), err)
	}
	part := &model.Partial{}
	for _, r := range all {
		c.add(part, f, r)
	}
	return part, locks.Missing(f.Path, len(part.Components))
}

func (c *cataloger) add(part *model.Partial, f plugin.FileInfo, r requirement) {
	if v, ok := pinned(r.spec); ok {
		comp := component(f, r.name, v, model.IDManifest, 0.8, f.Name())
		comp.Scope = r.scope
		part.AddComponent(comp)
	} else if c.cfg.IncludeUnpinned {
		comp := component(f, r.name, "", model.IDManifest, 0.4, f.Name())
		comp.Scope = r.scope
		if r.spec != "" {
			comp.Properties = map[string]string{"python:constraint": r.spec}
		}
		part.AddComponent(comp)
	}
}

// parseRequirement reads one of PEP 508: name[extra] >=1.0; marker. A direct URL has no version.
func parseRequirement(line, scope string) (requirement, bool) {
	line, _, _ = strings.Cut(line, ";")
	m := reqRe.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return requirement{}, false
	}
	return requirement{m[1], strings.Trim(strings.TrimSpace(m[3]), "()"), scope}, true
}

func parseRequirements(lines []string, scope string) []requirement {
	var out []requirement
	for _, l := range lines {
		if r, ok := parseRequirement(l, scope); ok {
			out = append(out, r)
		}
	}
	return out
}

// table reads the dependencies of Poetry and Pipenv: a version, or a table with it.
func table(deps map[string]any, scope string) []requirement {
	var out []requirement
	for _, name := range slices.Sorted(maps.Keys(deps)) {
		if strings.EqualFold(name, "python") {
			continue
		}
		r := requirement{name: name, scope: scope}
		r.spec, _ = deps[name].(string)
		if t, ok := deps[name].(map[string]any); ok {
			if t["path"] != nil {
				continue // a part of the project
			}
			r.spec, _ = t["version"].(string)
			if t["optional"] == true && r.scope == "" {
				r.scope = "optional"
			}
		}
		if r.spec == "*" {
			r.spec = ""
		}
		out = append(out, r)
	}
	return out
}

func pyproject(b []byte) ([]requirement, error) {
	var m struct {
		Project struct {
			Dependencies []string            `toml:"dependencies"`
			Optional     map[string][]string `toml:"optional-dependencies"`
		} `toml:"project"`
		Groups map[string][]any `toml:"dependency-groups"`
		Tool   struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
				Dev          map[string]any `toml:"dev-dependencies"`
				Group        map[string]struct {
					Dependencies map[string]any `toml:"dependencies"`
				} `toml:"group"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if err := toml.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	out := parseRequirements(m.Project.Dependencies, "")
	for _, k := range slices.Sorted(maps.Keys(m.Project.Optional)) {
		out = append(out, parseRequirements(m.Project.Optional[k], "optional")...)
	}
	for _, k := range slices.Sorted(maps.Keys(m.Groups)) { // for who develops the project
		for _, d := range m.Groups[k] {
			if s, ok := d.(string); ok {
				out = append(out, parseRequirements([]string{s}, model.ScopeExcluded)...)
			}
		}
	}
	p := m.Tool.Poetry
	out = append(out, table(p.Dependencies, "")...)
	out = append(out, table(p.Dev, model.ScopeExcluded)...)
	for _, k := range slices.Sorted(maps.Keys(p.Group)) {
		scope := model.ScopeExcluded
		if k == "main" {
			scope = ""
		}
		out = append(out, table(p.Group[k].Dependencies, scope)...)
	}
	return out, nil
}

func pipfile(b []byte) ([]requirement, error) {
	var m struct {
		Packages map[string]any `toml:"packages"`
		Dev      map[string]any `toml:"dev-packages"`
	}
	if err := toml.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return append(table(m.Packages, ""), table(m.Dev, model.ScopeExcluded)...), nil
}

// setupCfg reads install_requires in the section options: the lines after it, or its value.
func setupCfg(s string) []requirement {
	var out []requirement
	section, open := "", false
	for _, line := range strings.Split(s, "\n") {
		text := strings.TrimSpace(line)
		if text == "" || text[0] == '#' || text[0] == ';' {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if open {
				out = append(out, parseRequirements([]string{text}, "")...)
			}
			continue
		}
		open = false
		if text[0] == '[' {
			section = strings.Trim(text, "[]")
		} else if k, v, ok := strings.Cut(text, "="); ok && section == "options" && strings.TrimSpace(k) == "install_requires" {
			open = true
			out = append(out, parseRequirements([]string{v}, "")...)
		}
	}
	return out
}

var (
	installRe = regexp.MustCompile(`\binstall_requires\s*=\s*`)
	stringRe  = regexp.MustCompile(`(?m)#[^\n'"]*$|"([^"\n]*)"|'([^'\n]*)'`)
)

// setupPy reads the list of install_requires in the call of setup, if it is written there: the
// program is not run.
func setupPy(s string) ([]requirement, error) {
	at := installRe.FindStringIndex(s)
	if at == nil {
		return nil, nil
	}
	s = s[at[1]:]
	end := strings.IndexByte(s, ']')
	if s == "" || s[0] != '[' || end < 0 {
		return nil, fmt.Errorf("install_requires is computed: the dependencies are not known")
	}
	for strings.Count(s[:end+1], "[") > strings.Count(s[:end+1], "]") { // of the extras
		next := strings.IndexByte(s[end+1:], ']')
		if next < 0 {
			break
		}
		end += next + 1
	}
	var out []requirement
	for _, m := range stringRe.FindAllStringSubmatch(s[:end], -1) {
		out = append(out, parseRequirements([]string{m[1] + m[2]}, "")...)
	}
	return out, nil
}
