// Package hex catalogs the packages of Elixir and Erlang in mix.lock and rebar.lock.
package hex

import (
	"context"
	"log/slog"
	"path"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/joeg-ita/chark/pkg/model"
	"github.com/joeg-ita/chark/pkg/plugin"
)

// Name of the plugin.
const Name = "hex"

const maxSize = 16 << 20

// Factory creates the cataloger.
func Factory(cfg map[string]any, _ *slog.Logger) (plugin.Plugin, error) {
	return cataloger{}, plugin.DecodeConfig(cfg, &struct{}{})
}

type cataloger struct{}

func (cataloger) Name() string  { return Name }
func (cataloger) Offline() bool { return true }

func (cataloger) Match(f plugin.FileInfo) bool {
	return f.Name() == "mix.lock" || f.Name() == "rebar.lock"
}

// entry is a package of a lock file.
type entry struct {
	app       string // the name in the project; that of the package can be another
	name      string
	version   string
	namespace string // the organization that has it, if it is not public
	source    string // of a repository, with the commit
	sha256    string
	needs     []string // the names in the project
}

func (cataloger) Catalog(_ context.Context, in plugin.Input) (*model.Partial, error) {
	b, err := plugin.ReadAll(in, maxSize)
	if err != nil {
		return nil, err
	}
	f := in.File()
	var all []entry
	var development map[string]bool
	if f.Name() == "rebar.lock" {
		all = rebar(string(b))
	} else {
		all = mix(string(b))
		if m, err := in.Tree().Open(path.Join(path.Dir(f.Path), "mix.exs")); err == nil {
			defer func() { _ = m.Close() }()
			development = onlyDevelopment(read(m), all)
		}
	}
	part := &model.Partial{}
	ids := map[string]string{}
	for _, e := range all {
		if ids[e.app] != "" {
			continue
		}
		var q packageurl.Qualifiers
		if e.source != "" {
			q = packageurl.Qualifiers{{Key: "vcs_url", Value: "git+" + e.source + "@" + e.version}}
		}
		c := &model.Component{
			Type: model.TypeLibrary, Ecosystem: "hex", Group: e.namespace, Name: e.name, Version: e.version,
			PURL:      packageurl.NewPackageURL(packageurl.TypeHex, e.namespace, e.name, e.version, q, "").ToString(),
			Locations: []string{f.Location}, FoundBy: Name,
			Identified: model.Identification{Method: model.IDMetadata, Confidence: 0.9, Evidence: f.Name()},
		}
		if len(e.sha256) == 64 {
			c.Hashes = map[string]string{"SHA-256": strings.ToLower(e.sha256)}
		}
		if development[e.app] {
			c.Scope = model.ScopeExcluded
		}
		ids[e.app] = part.AddComponent(c).ID
	}
	for _, e := range all {
		for _, n := range e.needs {
			if ids[n] != "" && n != e.app {
				part.Relate(ids[e.app], ids[n], model.RelDependsOn)
			}
		}
	}
	return part, nil
}

var (
	// "plug": {:hex, :plug, "1.18.1", "inner checksum", [:mix], [dependencies], "hexpm", "checksum"},
	mixEntry = regexp.MustCompile(`"?(\w+)"?: \{:(hex|git), (?::"?([\w-]+)"?|"([^"]*)"), "([^"]+)"`)
	// {:hpax, "~> 1.1", [hex: :hpax, repo: "hexpm", optional: false]}
	mixNeed = regexp.MustCompile(`\{:"?(\w+)"?, [^\[\]{}]*\[hex: `)
	mixEnd  = regexp.MustCompile(`\], "([^"]*)"(?:, "([0-9a-fA-F]{64})")?\}`)
)

func mix(text string) []entry {
	var out []entry
	at := mixEntry.FindAllStringSubmatchIndex(text, -1)
	for i, m := range at {
		end := len(text)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		rest := text[m[1]:end]
		e := entry{app: text[m[2]:m[3]], version: text[m[10]:m[11]]}
		if text[m[4]:m[5]] == "git" {
			if m[8] < 0 {
				continue
			}
			e.name, e.source = e.app, text[m[8]:m[9]]
			out = append(out, e)
			continue
		}
		if m[6] < 0 {
			continue
		}
		e.name = text[m[6]:m[7]]
		for _, n := range mixNeed.FindAllStringSubmatch(rest, -1) {
			e.needs = append(e.needs, n[1])
		}
		if n := mixEnd.FindStringSubmatch(rest); n != nil {
			_, e.namespace, _ = strings.Cut(n[1], ":") // hexpm:organization
			e.sha256 = n[2]
		}
		out = append(out, e)
	}
	return out
}

var (
	rebarEntry = regexp.MustCompile(`\{<<"([^"]+)">>,\s*\{(?:pkg,\s*<<"([^"]+)">>,\s*<<"([^"]+)">>[^}]*|git,\s*"([^"]+)",\s*\{ref,\s*"([^"]+)"\}[^}]*)\}`)
	rebarHash  = regexp.MustCompile(`\{<<"([^"]+)">>,\s*<<"([0-9A-Fa-f]{64})">>\}`)
)

func rebar(text string) []entry {
	hashes := map[string]string{}
	if _, outer, ok := strings.Cut(text, "{pkg_hash_ext,"); ok { // the other ones are not of the archive
		for _, m := range rebarHash.FindAllStringSubmatch(outer, -1) {
			hashes[m[1]] = m[2]
		}
	}
	var out []entry
	for _, m := range rebarEntry.FindAllStringSubmatch(text, -1) {
		e := entry{app: m[1], name: m[2], version: m[3], sha256: hashes[m[1]]}
		if m[4] != "" {
			e.name, e.version, e.source = m[1], m[5], m[4]
		}
		out = append(out, e)
	}
	return out
}
